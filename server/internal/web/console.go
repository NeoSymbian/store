// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/NeoSymbian/store/server/internal/npk"
	"github.com/NeoSymbian/store/server/internal/sis"
)

type Workflow interface {
	Mine(ctx context.Context, githubID int64) ([]db.Submission, error)
	OwnedApps(ctx context.Context, githubID int64) ([]catalog.Summary, error)
	CreateDraft(ctx context.Context, githubID int64, login, slug string) (int64, error)
	Get(ctx context.Context, githubID int64, admin bool, id int64) (db.Submission, error)
	SaveListing(ctx context.Context, githubID, id int64, input db.ListingEdit) error
	UploadMedia(ctx context.Context, githubID, id int64, slot string, source io.Reader) error
	RemoveMedia(ctx context.Context, githubID, id int64, slot string) error
	UploadPackage(ctx context.Context, githubID, id int64, filename string, source io.Reader, input db.SISInput) error
	OpenMedia(ctx context.Context, githubID int64, admin bool, id int64, slot string) (io.ReadCloser, catalog.Media, error)
	Submit(ctx context.Context, githubID, id int64) error
	Revise(ctx context.Context, githubID, id int64) (int64, error)
	Discard(ctx context.Context, githubID, id int64) error
	Queue(ctx context.Context) ([]db.Submission, error)
	Decide(ctx context.Context, adminID int64, adminLogin string, id int64, decision, note string, systemCaps []string) error
	Keys(ctx context.Context, githubID int64) ([]db.DevKey, error)
	AddKey(ctx context.Context, githubID int64, pub []byte, label string) error
	RevokeKey(ctx context.Context, actor int64, admin bool, id int64) error
	ReserveUIDs(ctx context.Context, githubID int64, another bool) (db.UIDRange, error)
	UIDRanges(ctx context.Context, githubID int64) ([]db.UIDRange, error)
	Reports(ctx context.Context) ([]catalog.Report, error)
	SetRatingHidden(ctx context.Context, adminID int64, appID string, key []byte, hidden bool) error
	AppInstalls(ctx context.Context, githubID int64) (map[string]int64, error)
	DeveloperReviews(ctx context.Context, githubID int64, app string, after *db.ReviewCursor) ([]db.OwnerReview, error)
	Developers(ctx context.Context) ([]db.Developer, error)
	Developer(ctx context.Context, githubID int64) (db.Developer, error)
	SetSuspended(ctx context.Context, adminID, githubID int64, suspended bool, note string) error
	SetAdmin(ctx context.Context, ownerID, githubID int64, admin bool, note string) error
	MachineRelease(ctx context.Context, body io.Reader, channel string, ts int64, sig []byte, now time.Time, source db.MachineSource) (db.MachineResult, error)
	CIRelease(ctx context.Context, body io.Reader, upload db.CIUpload) (db.CIResult, error)
	DevReleases(ctx context.Context) ([]db.DevRelease, error)
	Promote(ctx context.Context, ownerID int64, appID, abi string, code uint64) error
}

type keysPage struct {
	Keys   []db.DevKey
	Ranges []db.UIDRange
}

type appRow struct {
	catalog.Summary
	Installs int64
}

type dashboardPage struct {
	Apps        []appRow
	Submissions []db.Submission
	Waiting     int
}

type releasePickPage struct {
	Apps   []catalog.Summary
	Drafts []db.Submission
}

// queueRow is one release or listing edit waiting for review, with the board's "What" summary.
type queueRow struct {
	db.Submission
	What  string
	Added []string
}

type queuePage struct {
	Items   []queueRow
	Reports []catalog.Report
}

type reviewsPage struct {
	Apps    []catalog.Summary
	App     string
	Reviews []db.OwnerReview
	// Older is the cursor of the next page, empty on the last one; Paged: this is not the first page.
	Older string
	Paged bool
}

type developerPage struct {
	Developer db.Developer
	// Admin: the account is the owner or a granted admin. Protected: the viewer may not suspend it or revoke its keys.
	Admin       bool
	Owner       bool
	Protected   bool
	Keys        []db.DevKey
	Submissions []db.Submission
}

type artworkSlot struct {
	Name, Label string
	Media       catalog.Media
}

type editorPage struct {
	Submission db.Submission
	Categories []catalog.Category
	Artwork    []artworkSlot
}

type reviewPage struct {
	Submission db.Submission
	Artwork    []artworkSlot
	Package    sis.Package
	NPK        npk.Package
	Added      []string
	Removed    []string
	SystemCaps []string
	AdminView  bool
}

func (s *Site) RegisterConsole(mux *http.ServeMux, login *auth.Auth) {
	s.ownerID = login.OwnerID()
	mux.Handle("GET /console/{$}", login.Require(http.HandlerFunc(s.dashboard)))
	mux.Handle("POST /console/drafts", login.Require(http.HandlerFunc(s.createDraft)))
	mux.Handle("GET /console/submissions/{id}", login.Require(http.HandlerFunc(s.submission)))
	mux.Handle("GET /console/submissions/{id}/release", login.Require(http.HandlerFunc(s.releaseEditor)))
	mux.Handle("POST /console/submissions/{id}/listing", login.Require(http.HandlerFunc(s.saveListing)))
	mux.Handle("POST /console/submissions/{id}/media/{slot}", login.Require(http.HandlerFunc(s.uploadMedia)))
	mux.Handle("POST /console/submissions/{id}/media/{slot}/remove", login.Require(http.HandlerFunc(s.removeMedia)))
	mux.Handle("POST /console/submissions/{id}/release", login.Require(http.HandlerFunc(s.uploadRelease)))
	mux.Handle("GET /console/submissions/{id}/media/{slot}", login.Require(http.HandlerFunc(s.previewMedia)))
	mux.Handle("POST /console/submissions/{id}/submit", login.Require(http.HandlerFunc(s.submit)))
	mux.Handle("POST /console/submissions/{id}/revise", login.Require(http.HandlerFunc(s.revise)))
	mux.Handle("POST /console/submissions/{id}/discard", login.Require(http.HandlerFunc(s.discard)))
	mux.Handle("GET /console/review", login.Admin(http.HandlerFunc(s.queue)))
	mux.Handle("GET /console/review/{id}", login.Admin(http.HandlerFunc(s.review)))
	mux.Handle("POST /console/review/{id}", login.Admin(http.HandlerFunc(s.decide)))
	mux.Handle("GET /console/keys", login.Require(http.HandlerFunc(s.keys)))
	mux.Handle("POST /console/keys", login.Require(http.HandlerFunc(s.addKey)))
	mux.Handle("POST /console/keys/{id}/revoke", login.Require(http.HandlerFunc(s.revokeKey)))
	mux.Handle("POST /console/uids", login.Require(http.HandlerFunc(s.reserveUIDs)))
	mux.Handle("GET /console/reports", login.Admin(http.HandlerFunc(s.reports)))
	mux.Handle("POST /console/ratings/{app}/{key}", login.Admin(http.HandlerFunc(s.moderate)))
	mux.Handle("GET /console/release", login.Require(http.HandlerFunc(s.newRelease)))
	mux.Handle("GET /console/reviews", login.Require(http.HandlerFunc(s.ownerReviews)))
	mux.Handle("GET /console/developers", login.Admin(http.HandlerFunc(s.developers)))
	mux.Handle("GET /console/developers/{id}", login.Admin(http.HandlerFunc(s.developer)))
	mux.Handle("POST /console/developers/{id}/suspend", login.Admin(http.HandlerFunc(s.suspend)))
	mux.Handle("POST /console/developers/{id}/keys/{key}/revoke", login.Admin(http.HandlerFunc(s.adminRevokeKey)))
	mux.Handle("POST /console/developers/{id}/admin", login.Owner(http.HandlerFunc(s.setAdmin)))
	mux.Handle("GET /console/dev", login.Owner(http.HandlerFunc(s.devReleases)))
	mux.Handle("POST /console/dev/promote", login.Owner(http.HandlerFunc(s.promote)))
	s.registerClassic(mux, login)
	s.registerReportConsole(mux, login)
	s.registerPublishing(mux, login)
}

// consolePage fills the page chrome; nav names the sidebar item to mark as current.
func consolePage(r *http.Request, title, nav string, data any) page {
	actor := auth.Current(r)
	return page{Title: title, Console: true, Nav: nav, CSRF: actor.CSRF, Login: actor.Login, Admin: actor.Admin, Owner: actor.Owner, Data: data}
}

func (s *Site) dashboard(w http.ResponseWriter, r *http.Request) {
	id := auth.Current(r).ID
	apps, err := s.workflow.OwnedApps(r.Context(), id)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	submissions, err := s.workflow.Mine(r.Context(), id)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	installs, err := s.workflow.AppInstalls(r.Context(), id)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	render(w, http.StatusOK, "dashboard", consolePage(r, "My apps", "apps", dashboard(apps, submissions, installs)))
}

// dashboard builds the My apps table: a row per live app, then a row per open or refused submission.
func dashboard(apps []catalog.Summary, submissions []db.Submission, installs map[string]int64) dashboardPage {
	view := dashboardPage{Apps: make([]appRow, 0, len(apps))}
	for _, app := range apps {
		view.Apps = append(view.Apps, appRow{Summary: app, Installs: installs[app.ID]})
	}
	for _, item := range submissions {
		if item.Status == "approved" {
			continue
		}
		if item.Status == "pending" {
			view.Waiting++
		}
		view.Submissions = append(view.Submissions, item)
	}
	return view
}

func (s *Site) createDraft(w http.ResponseWriter, r *http.Request) {
	actor := auth.Current(r)
	id, err := s.workflow.CreateDraft(r.Context(), actor.ID, actor.Login, r.PostFormValue("slug"))
	if err != nil {
		consoleError(w, r, err)
		return
	}
	if r.PostFormValue("next") == "release" {
		http.Redirect(w, r, "/console/submissions/"+strconv.FormatInt(id, 10)+"/release", http.StatusSeeOther)
		return
	}
	redirectSubmission(w, r, id)
}

// newRelease is the sidebar's New release: pick an app, then upload on its draft's release page.
func (s *Site) newRelease(w http.ResponseWriter, r *http.Request) {
	id := auth.Current(r).ID
	apps, err := s.workflow.OwnedApps(r.Context(), id)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	submissions, err := s.workflow.Mine(r.Context(), id)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	view := releasePickPage{}
	open := map[string]bool{}
	for _, item := range submissions {
		if item.Status == "draft" {
			view.Drafts = append(view.Drafts, item)
			open[item.Slug] = true
		} else if item.Status == "pending" {
			open[item.Slug] = true
		}
	}
	for _, app := range apps {
		if !open[app.ID] {
			view.Apps = append(view.Apps, app)
		}
	}
	render(w, http.StatusOK, "pick-release", consolePage(r, "New release", "release", view))
}

func redirectSubmission(w http.ResponseWriter, r *http.Request, id int64) {
	http.Redirect(w, r, "/console/submissions/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

func submissionID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		return 0, db.ErrReviewNotFound
	}
	return id, nil
}

func (s *Site) lookup(r *http.Request, review bool) (db.Submission, error) {
	id, err := submissionID(r)
	if err != nil {
		return db.Submission{}, err
	}
	return s.workflow.Get(r.Context(), auth.Current(r).ID, review, id)
}

func (s *Site) submission(w http.ResponseWriter, r *http.Request) {
	item, err := s.lookup(r, false)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	if item.Status == "draft" {
		s.renderEditor(w, r, item, http.StatusOK, "")
		return
	}
	render(w, http.StatusOK, "review", consolePage(r, "Submission", "apps", describeReview(item, false)))
}

func (s *Site) renderEditor(w http.ResponseWriter, r *http.Request, item db.Submission, status int, message string) {
	categories, err := s.catalogue.Categories(r.Context())
	if err != nil {
		consoleError(w, r, err)
		return
	}
	view := consolePage(r, "Listing editor", "apps", editorPage{Submission: item, Categories: categories, Artwork: artwork(item)})
	view.Error = message
	render(w, status, "editor", view)
}

func (s *Site) releaseEditor(w http.ResponseWriter, r *http.Request) {
	item, err := s.lookup(r, false)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	if item.Status != "draft" {
		redirectSubmission(w, r, item.ID)
		return
	}
	render(w, http.StatusOK, "release", consolePage(r, "New release", "release", describeReview(item, false)))
}

func (s *Site) saveListing(w http.ResponseWriter, r *http.Request) {
	id, err := submissionID(r)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	input := db.ListingEdit{
		Name: r.PostFormValue("name"), Summary: r.PostFormValue("summary"), Description: r.PostFormValue("description"),
		Category: r.PostFormValue("category"), Kind: r.PostFormValue("kind"), Licence: r.PostFormValue("licence"),
		SourceURL: r.PostFormValue("source"),
	}
	err = s.workflow.SaveListing(r.Context(), auth.Current(r).ID, id, input)
	if errors.Is(err, db.ErrReviewInvalid) {
		item, readErr := s.lookup(r, false)
		if readErr == nil {
			item.Listing = input
			s.renderEditor(w, r, item, http.StatusBadRequest, reviewMessage(err))
			return
		}
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	redirectSubmission(w, r, id)
}

func (s *Site) removeMedia(w http.ResponseWriter, r *http.Request) {
	id, err := submissionID(r)
	if err == nil {
		err = s.workflow.RemoveMedia(r.Context(), auth.Current(r).ID, id, r.PathValue("slot"))
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	redirectSubmission(w, r, id)
}

func (s *Site) previewMedia(w http.ResponseWriter, r *http.Request) {
	id, err := submissionID(r)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	actor := auth.Current(r)
	file, media, err := s.workflow.OpenMedia(r.Context(), actor.ID, actor.Admin, id, r.PathValue("slot"))
	if err != nil {
		consoleError(w, r, err)
		return
	}
	defer file.Close()
	if (media.MIME != "image/png" && media.MIME != "image/jpeg") || media.Size < 1 || media.Size > catalog.MaxImageBytes {
		consoleError(w, r, errors.New("invalid preview metadata"))
		return
	}
	w.Header().Set("Content-Type", media.MIME)
	w.Header().Set("Content-Length", strconv.FormatInt(media.Size, 10))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	if r.Method != http.MethodHead {
		_, _ = io.CopyN(w, file, media.Size)
	}
}

func (s *Site) submit(w http.ResponseWriter, r *http.Request) {
	id, err := submissionID(r)
	if err == nil {
		err = s.workflow.Submit(r.Context(), auth.Current(r).ID, id)
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	redirectSubmission(w, r, id)
}

func (s *Site) revise(w http.ResponseWriter, r *http.Request) {
	id, err := submissionID(r)
	if err == nil {
		id, err = s.workflow.Revise(r.Context(), auth.Current(r).ID, id)
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	redirectSubmission(w, r, id)
}

func (s *Site) discard(w http.ResponseWriter, r *http.Request) {
	id, err := submissionID(r)
	if err == nil {
		err = s.workflow.Discard(r.Context(), auth.Current(r).ID, id)
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	http.Redirect(w, r, "/console/", http.StatusSeeOther)
}

func (s *Site) queue(w http.ResponseWriter, r *http.Request) {
	items, err := s.workflow.Queue(r.Context())
	if err != nil {
		consoleError(w, r, err)
		return
	}
	reports, err := s.workflow.Reports(r.Context())
	if err != nil {
		consoleError(w, r, err)
		return
	}
	render(w, http.StatusOK, "queue", consolePage(r, "Review queue", "queue", queuePage{Items: queueRows(items), Reports: reports}))
}

func (s *Site) review(w http.ResponseWriter, r *http.Request) {
	item, err := s.lookup(r, true)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	render(w, http.StatusOK, "review", consolePage(r, "Submission review", "queue", describeReview(item, true)))
}

func (s *Site) decide(w http.ResponseWriter, r *http.Request) {
	id, err := submissionID(r)
	actor := auth.Current(r)
	if err == nil && r.PostFormValue("decision") == "approve" && !actor.Owner {
		// Approving signs with the store key: an admin's own submission needs a second pair of eyes.
		var item db.Submission
		if item, err = s.lookup(r, true); err == nil && item.OwnerID == actor.ID {
			err = errSelfApproval
		}
	}
	if err == nil {
		_ = r.ParseForm()
		err = s.workflow.Decide(r.Context(), actor.ID, actor.Login, id, r.PostFormValue("decision"), r.PostFormValue("note"),
			r.PostForm["cap"])
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	http.Redirect(w, r, "/console/review", http.StatusSeeOther)
}

func artwork(item db.Submission) []artworkSlot {
	slots := []artworkSlot{{Name: "icon", Label: "Icon (512 × 512)"}, {Name: "banner", Label: "Banner (1080 × 480)"}}
	for position := 1; position <= 8; position++ {
		slots = append(slots, artworkSlot{Name: fmt.Sprintf("screenshot-%d", position), Label: fmt.Sprintf("Screenshot %d", position)})
	}
	for i := range slots {
		slots[i].Media = item.Media[slots[i].Name]
	}
	return slots
}

func describeReview(item db.Submission, admin bool) reviewPage {
	report := reviewPage{Submission: item, Artwork: artwork(item), AdminView: admin}
	if item.Release != nil {
		if item.Release.Format == "npk" {
			_ = json.Unmarshal(item.Release.Metadata, &report.NPK)
		} else {
			_ = json.Unmarshal(item.Release.Metadata, &report.Package)
		}
		report.SystemCaps = catalog.SystemCapabilities(item.Release.Capabilities)
		if item.BaseListed {
			// A new listing has no earlier release, so nothing is "new" against it.
			report.Added = difference(item.Release.Capabilities, item.PreviousCapabilities)
		}
		report.Removed = difference(item.PreviousCapabilities, item.Release.Capabilities)
	}
	return report
}

func difference(left, right []string) []string {
	var result []string
	for _, cap := range left {
		if !slices.Contains(right, cap) {
			result = append(result, cap)
		}
	}
	return result
}

func consoleError(w http.ResponseWriter, r *http.Request, err error) {
	err = db.GradeRefusal(err)
	status := reviewStatus(err)
	if status == http.StatusInternalServerError {
		slog.Error("Store console request failed", "error", err)
	}
	value := consolePage(r, http.StatusText(status), "", nil)
	value.Error = reviewMessage(err)
	render(w, status, "error", value)
}

func reviewStatus(err error) int {
	var oversized *http.MaxBytesError
	switch {
	case errors.As(err, &oversized):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, db.ErrReviewNotFound):
		return http.StatusNotFound
	case errors.Is(err, db.ErrReviewConflict):
		return http.StatusConflict
	case errors.Is(err, db.ErrReviewInvalid):
		return http.StatusBadRequest
	case errors.Is(err, db.ErrReviewQuota):
		return http.StatusTooManyRequests
	case errors.Is(err, db.ErrUnauthorized):
		return http.StatusUnauthorized
	case errors.Is(err, errForbidden), errors.Is(err, errSelfApproval), errors.Is(err, db.ErrForbidden):
		return http.StatusForbidden
	default:
		return http.StatusInternalServerError
	}
}

func reviewMessage(err error) string {
	switch reviewStatus(err) {
	case http.StatusRequestEntityTooLarge:
		return "The upload is too large."
	case http.StatusNotFound:
		return "This submission or attachment is unavailable."
	case http.StatusConflict:
		if !errors.Is(err, db.ErrReviewConflict) || err.Error() == db.ErrReviewConflict.Error() {
			return "The submission is no longer current. Open it again to see the latest status."
		}
		return err.Error()
	case http.StatusBadRequest, http.StatusForbidden:
		return err.Error()
	case http.StatusTooManyRequests:
		if err.Error() != db.ErrReviewQuota.Error() {
			return err.Error()
		}
		return "The draft or upload limit has been reached. Remove an unused draft and try again."
	default:
		return "The Store could not complete this request."
	}
}

func (s *Site) keys(w http.ResponseWriter, r *http.Request) {
	id := auth.Current(r).ID
	keys, err := s.workflow.Keys(r.Context(), id)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	ranges, err := s.workflow.UIDRanges(r.Context(), id)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	render(w, http.StatusOK, "keys", consolePage(r, "Signing keys", "keys", keysPage{Keys: keys, Ranges: ranges}))
}

func (s *Site) addKey(w http.ResponseWriter, r *http.Request) {
	pub, err := db.ParsePublicKey(r.PostFormValue("pubkey"))
	if err == nil {
		err = s.workflow.AddKey(r.Context(), auth.Current(r).ID, pub, r.PostFormValue("label"))
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	http.Redirect(w, r, "/console/keys", http.StatusSeeOther)
}

func (s *Site) revokeKey(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		consoleError(w, r, db.ErrReviewNotFound)
		return
	}
	actor := auth.Current(r)
	if err := s.workflow.RevokeKey(r.Context(), actor.ID, false, id); err != nil {
		consoleError(w, r, err)
		return
	}
	http.Redirect(w, r, "/console/keys", http.StatusSeeOther)
}

func (s *Site) reserveUIDs(w http.ResponseWriter, r *http.Request) {
	if _, err := s.workflow.ReserveUIDs(r.Context(), auth.Current(r).ID, false); err != nil {
		consoleError(w, r, err)
		return
	}
	http.Redirect(w, r, "/console/keys", http.StatusSeeOther)
}

func (s *Site) reports(w http.ResponseWriter, r *http.Request) {
	items, err := s.workflow.Reports(r.Context())
	if err != nil {
		consoleError(w, r, err)
		return
	}
	render(w, http.StatusOK, "reports", consolePage(r, "Reported reviews", "queue", items))
}

func (s *Site) moderate(w http.ResponseWriter, r *http.Request) {
	key, err := hex.DecodeString(r.PathValue("key"))
	action := r.PostFormValue("action")
	if err != nil || len(key) != 32 || (action != "hide" && action != "show") {
		consoleError(w, r, db.ErrReviewInvalid)
		return
	}
	err = s.workflow.SetRatingHidden(r.Context(), auth.Current(r).ID, r.PathValue("app"), key, action == "hide")
	if errors.Is(err, catalog.ErrNotFound) {
		err = db.ErrReviewNotFound
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	target := "/console/reports"
	if r.PostFormValue("return") == "queue" {
		target = "/console/review"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

// queueRows summarises each waiting submission as the queue board does: new listing, update or listing edit,
// plus the capabilities it adds and, for a new listing, its licence.
func queueRows(items []db.Submission) []queueRow {
	rows := make([]queueRow, 0, len(items))
	for _, item := range items {
		row := queueRow{Submission: item}
		switch {
		case !item.BaseListed:
			row.What = "new"
			if item.Release != nil && item.Release.Input.Licence != "" {
				row.What += " · " + item.Release.Input.Licence
			}
		case item.Release != nil:
			row.What = "update"
		default:
			row.What = "listing edit"
		}
		if item.Release != nil && item.BaseListed {
			row.Added = difference(item.Release.Capabilities, item.PreviousCapabilities)
		}
		rows = append(rows, row)
	}
	return rows
}

func (s *Site) ownerReviews(w http.ResponseWriter, r *http.Request) {
	id := auth.Current(r).ID
	apps, err := s.workflow.OwnedApps(r.Context(), id)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	app := r.URL.Query().Get("app")
	if app != "" && !slices.ContainsFunc(apps, func(a catalog.Summary) bool { return a.ID == app }) {
		consoleError(w, r, db.ErrReviewNotFound)
		return
	}
	view := reviewsPage{Apps: apps, App: app, Paged: r.URL.Query().Has("before")}
	var after *db.ReviewCursor
	if view.Paged {
		if after, err = decodeReviewCursor(r.URL.Query().Get("before")); err != nil {
			consoleError(w, r, err)
			return
		}
	}
	view.Reviews, err = s.workflow.DeveloperReviews(r.Context(), id, app, after)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	if len(view.Reviews) > db.ReviewPage {
		view.Reviews = view.Reviews[:db.ReviewPage]
		view.Older = encodeReviewCursor(view.Reviews[db.ReviewPage-1])
	}
	render(w, http.StatusOK, "reviews", consolePage(r, "Reviews", "reviews", view))
}

// The Reviews page cursor: the last review's time (µs, as Postgres keeps it), app and device key.
func encodeReviewCursor(last db.OwnerReview) string {
	raw := fmt.Sprintf("%d|%s|%x", last.UpdatedAt.UnixMicro(), last.AppID, last.Key)
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func decodeReviewCursor(value string) (*db.ReviewCursor, error) {
	invalid := fmt.Errorf("%w: unknown page of reviews", db.ErrReviewInvalid)
	raw, err := base64.RawURLEncoding.DecodeString(value)
	parts := strings.Split(string(raw), "|")
	if err != nil || len(parts) != 3 {
		return nil, invalid
	}
	micros, err := strconv.ParseInt(parts[0], 10, 64)
	key, keyErr := hex.DecodeString(parts[2])
	if err != nil || keyErr != nil || len(key) != 32 || parts[1] == "" {
		return nil, invalid
	}
	return &db.ReviewCursor{UpdatedAt: time.UnixMicro(micros), AppID: parts[1], Key: key}, nil
}

func (s *Site) developers(w http.ResponseWriter, r *http.Request) {
	items, err := s.workflow.Developers(r.Context())
	if err != nil {
		consoleError(w, r, err)
		return
	}
	for i := range items {
		items[i].Admin = items[i].Admin || items[i].ID == s.ownerID
	}
	render(w, http.StatusOK, "developers", consolePage(r, "Developers", "developers", items))
}

func developerID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		return 0, db.ErrReviewNotFound
	}
	return id, nil
}

func (s *Site) developer(w http.ResponseWriter, r *http.Request) {
	id, err := developerID(r)
	var view developerPage
	if err == nil {
		view.Developer, err = s.workflow.Developer(r.Context(), id)
	}
	if err == nil {
		view.Keys, err = s.workflow.Keys(r.Context(), id)
	}
	if err == nil {
		view.Submissions, err = s.workflow.Mine(r.Context(), id)
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	view.Owner = id == s.ownerID
	view.Admin = view.Owner || view.Developer.Admin
	view.Protected = s.protected(r, view.Developer)
	render(w, http.StatusOK, "developer", consolePage(r, "@"+view.Developer.Login, "developers", view))
}

// errForbidden is an admin action on an account only the owner may touch.
var errForbidden = errors.New("only the store owner can change an admin's account")

var errSelfApproval = errors.New("another admin must approve your own submission")

// protected: the owner can't be suspended, and only the owner acts on another admin's account.
func (s *Site) protected(r *http.Request, target db.Developer) bool {
	actor := auth.Current(r)
	return target.ID == s.ownerID || target.ID == actor.ID || target.Admin && !actor.Owner
}

// guard loads the target account and refuses a protected one.
func (s *Site) guard(r *http.Request) (int64, error) {
	id, err := developerID(r)
	if err != nil {
		return 0, err
	}
	target, err := s.workflow.Developer(r.Context(), id)
	if err == nil && s.protected(r, target) {
		err = errForbidden
	}
	return id, err
}

func (s *Site) suspend(w http.ResponseWriter, r *http.Request) {
	id, err := s.guard(r)
	action := r.PostFormValue("action")
	if err == nil && action != "suspend" && action != "unsuspend" {
		err = db.ErrReviewInvalid
	}
	if err == nil {
		err = s.workflow.SetSuspended(r.Context(), auth.Current(r).ID, id, action == "suspend", r.PostFormValue("note"))
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	http.Redirect(w, r, "/console/developers/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

func (s *Site) setAdmin(w http.ResponseWriter, r *http.Request) {
	id, err := developerID(r)
	action := r.PostFormValue("action")
	if err == nil && action != "grant" && action != "revoke" {
		err = db.ErrReviewInvalid
	}
	if err == nil {
		err = s.workflow.SetAdmin(r.Context(), auth.Current(r).ID, id, action == "grant", r.PostFormValue("note"))
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	http.Redirect(w, r, "/console/developers/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

func (s *Site) adminRevokeKey(w http.ResponseWriter, r *http.Request) {
	id, err := s.guard(r)
	key, keyErr := strconv.ParseInt(r.PathValue("key"), 10, 64)
	if err == nil && (keyErr != nil || key < 1) {
		err = db.ErrReviewNotFound
	}
	if err == nil {
		// The guard checked the account in the path, so the key must be that account's.
		var keys []db.DevKey
		keys, err = s.workflow.Keys(r.Context(), id)
		if err == nil && !slices.ContainsFunc(keys, func(k db.DevKey) bool { return k.ID == key }) {
			err = db.ErrReviewNotFound
		}
	}
	if err == nil {
		err = s.workflow.RevokeKey(r.Context(), auth.Current(r).ID, true, key)
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	http.Redirect(w, r, "/console/developers/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}
