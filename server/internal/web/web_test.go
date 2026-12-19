// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/db"
)

type fakeCatalogue struct {
	results []catalog.Summary
	cats    []catalog.Category
	detail  catalog.Detail
	err     error
	query   string
	kind    string
	cat     string
	offset  int
	limit   int
}

func (f *fakeCatalogue) Browse(_ context.Context, query, kind, category string, offset, limit int) ([]catalog.Summary, error) {
	f.query, f.kind, f.cat, f.offset, f.limit = query, kind, category, offset, limit
	return f.results, nil
}

func (f *fakeCatalogue) Categories(context.Context) ([]catalog.Category, error) {
	return f.cats, nil
}

func (f *fakeCatalogue) Detail(context.Context, string, string, ...string) (catalog.Detail, error) {
	return f.detail, f.err
}

func TestBrowseValidatesFiltersAndLinksPages(t *testing.T) {
	repo := &fakeCatalogue{cats: []catalog.Category{{Slug: "tools", Name: "Tools", Kind: "app"}}}
	for i := 0; i < pageSize+1; i++ {
		repo.results = append(repo.results, catalog.Summary{ID: fmt.Sprintf("tool-%d", i), Name: fmt.Sprintf("Tool %d", i), Kind: "app", Platform: "s60"})
	}
	mux := http.NewServeMux()
	New(repo, nil).RegisterPublic(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/?q=debug&kind=app&cat=tools&page=2", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || repo.query != "debug" || repo.kind != "app" || repo.cat != "tools" || repo.offset != pageSize || repo.limit != pageSize+1 {
		t.Fatalf("browse status %d, query %#v", rec.Code, repo)
	}
	for _, text := range []string{"App catalogue", "Tool 23", `/?cat=tools&amp;kind=app&amp;q=debug`, `/?cat=tools&amp;kind=app&amp;page=3&amp;q=debug`} {
		if !strings.Contains(body, text) {
			t.Errorf("missing %q", text)
		}
	}
	if strings.Contains(body, "Tool 24") || strings.Contains(body, "Developer console") {
		t.Fatal("browser rendered a lookahead row or disabled console link")
	}
	for _, path := range []string{"/?kind=all", "/?cat=UPPER", "/?q=one&q=two", "/?page=-3", "/?page=99999999999999", "/?q=%FF"} {
		t.Run(path, func(t *testing.T) {
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			if response.Code != http.StatusBadRequest {
				t.Errorf("status %d, want 400", response.Code)
			}
		})
	}
}

func TestDetailRendersApprovedReleaseAndEscapesText(t *testing.T) {
	const packagePath = "/dl/d5a90db4801600b6f8073cb396620b4d198d13453948be6de500c49afbc40643"
	repo := &fakeCatalogue{
		detail: catalog.Detail{
			Summary:     catalog.Summary{ID: "neodebug", Name: "NeoDebug", Summary: "Crash & device diagnostics", Platform: "s60"},
			Developer:   catalog.Developer{Name: "NeoSymbian"},
			Texts:       map[string]catalog.Text{"en": {Description: "<script>ignored</script>"}, "hy": {Description: "other locale"}},
			SourceURL:   "https://github.com/NeoSymbian/store",
			Screenshots: []catalog.Media{{SHA256: "screen", Width: 240, Height: 320}},
			Releases:    []catalog.Release{{Version: "0.1.1", Download: packagePath, Notes: "Allowed notices", Size: 1390632}},
		},
	}
	mux := http.NewServeMux()
	New(repo, nil).RegisterPublic(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/apps/neodebug", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Security-Policy") == "" ||
		!strings.Contains(body, packagePath) || !strings.Contains(body, "Allowed notices") ||
		!strings.Contains(body, "<p>Crash &amp; device diagnostics</p>") ||
		!strings.Contains(body, "Screenshot 1") || !strings.Contains(body, "&lt;script&gt;ignored&lt;/script&gt;") ||
		strings.Contains(body, "<script>ignored") || strings.Contains(body, "other locale") {
		t.Fatalf("unexpected app detail (status %d): %s", rec.Code, body)
	}
	repo.err = catalog.ErrNotFound
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/apps/missing", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), packagePath) {
		t.Fatal("unpublished app detail is visible")
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/index", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatal("website captured the existing API path")
	}
}

func TestConsoleViewsRenderPrivateFieldsAndReviewDiff(t *testing.T) {
	item := db.Submission{
		ID: 3, OwnerID: 9, OwnerLogin: "developer", Slug: "example", Status: "pending", BaseListed: true, HasRelease: true,
		Listing: db.ListingEdit{Name: "Example", Category: "tools", Kind: "app"},
		Release: &catalog.PreparedRelease{
			Metadata: []byte(`{"name":"Example package","install_type":"SA"}`), Capabilities: []string{"NetworkServices", "New"},
			Input: catalog.ReleaseInput{Licence: "MIT", Source: "build 123", Notes: "Public notes"},
			Proof: []byte("private <clearance>"),
		},
		PreviousCapabilities: []string{"NetworkServices", "Old"},
	}
	for _, entry := range []struct {
		view string
		data any
		want string
	}{
		{"dashboard", dashboardPage{Submissions: []db.Submission{item}}, "/console/submissions/3"},
		{"editor", editorPage{Submission: item, Artwork: artwork(item)}, "Screenshot 8"},
		{"release", describeReview(item, false), "private &lt;clearance&gt;"},
		{"queue", queuePage{Items: queueRows([]db.Submission{item})}, "+New"},
		{"review", describeReview(item, true), "Example package"},
		{"keys", keysPage{Ranges: []db.UIDRange{{First: 0xE1000000, Last: 0xE10000FF}}}, "0xE1000000–0xE10000FF"},
		{"reviews", reviewsPage{Reviews: []db.OwnerReview{{AppID: "example", Device: "77AB", Stars: 4, Text: "Nice <b>"}}}, "Nice &lt;b&gt;"},
		{"developers", []db.Developer{{ID: 7, Login: "dev", SuspendedNote: "x", SuspendedAt: &time.Time{}}}, "Suspended"},
		{"developer", developerPage{Developer: db.Developer{ID: 7, Login: "dev"}}, `action="/console/developers/7/suspend"`},
		{"pick-release", releasePickPage{Apps: []catalog.Summary{{ID: "example", Name: "Ёxample"}}}, `value="release"`},
		{"publishing-pick", []catalog.Summary{{ID: "example", Name: "Example"}}, `href="/console/apps/example/publishing"`},
		{"publishing", publishingPage{App: catalog.Summary{ID: "example", Name: "Example"}, Apps: []catalog.Summary{{ID: "example"}},
			Links: []linkRow{{RepoLink: db.RepoLink{ID: 4, Repository: "octo/notes", Apps: []string{"example"}},
				Keys: []db.DevKey{{ID: 5, Label: "CI", PubKey: "ab"}}}},
			Tokens: []db.APIToken{{ID: 6, Apps: []string{"example"}, Channels: []string{"dev"}}},
			Codes:  []db.InviteCode{{ID: 7, Code: "ABCDEFGH"}}, Token: "nst_secret"},
			`neostore://test/ABCDEFGH`},
	} {
		t.Run(entry.view, func(t *testing.T) {
			rec := httptest.NewRecorder()
			render(rec, http.StatusOK, entry.view, page{Title: "Console", Login: "owner", CSRF: "example-token", Admin: true, Data: entry.data})
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), entry.want) {
				t.Fatalf("status %d, missing %q in %s", rec.Code, entry.want, rec.Body.String())
			}
			if entry.view == "review" {
				for _, wanted := range []string{"New", "Old", "private &lt;clearance&gt;", "example-token", "Approve"} {
					if !strings.Contains(rec.Body.String(), wanted) {
						t.Errorf("review missing %q", wanted)
					}
				}
			}
		})
	}
}

func TestReleasePartsPreservesEvidenceAndStreamsPackage(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, field := range []struct{ name, value string }{
		{"source", "build provenance"}, {"licence", "MIT"}, {"notes", "redistribution notice"}, {"proof", "clearance"},
	} {
		if err := writer.WriteField(field.name, field.value); err != nil {
			t.Fatal(err)
		}
	}
	file, err := writer.CreateFormFile("file", "fixture.sis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("SIS fixture")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	input, part, err := releaseParts(multipart.NewReader(&body, writer.Boundary()))
	if err != nil {
		t.Fatal(err)
	}
	if input.Licence != "MIT" || string(input.Proof) != "clearance" || input.Notes != "redistribution notice" ||
		input.Source != "build provenance" || part.FileName() != "fixture.sis" {
		t.Fatalf("unexpected release fields %#v", input)
	}
	payload, err := io.ReadAll(part)
	if err != nil || string(payload) != "SIS fixture" {
		t.Fatalf("unexpected package %q: %v", payload, err)
	}
}

func TestBoundedUploadRejectsOversizeBeforeReader(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/console/submissions/3/release", strings.NewReader("too large"))
	rec := httptest.NewRecorder()
	multipartUpload(rec, req, 3, func(*multipart.Reader) error {
		t.Fatal("read oversized upload")
		return nil
	})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("upload status %d", rec.Code)
	}
}

func TestConsoleNavShowsAdminItemsOnlyToAdmins(t *testing.T) {
	for _, admin := range []bool{false, true} {
		rec := httptest.NewRecorder()
		render(rec, http.StatusOK, "keys", page{Title: "Keys", Console: true, Nav: "keys", Login: "dev", CSRF: "t", Admin: admin, Data: keysPage{}})
		body := rec.Body.String()
		if strings.Contains(body, `href="/console/developers"`) != admin || strings.Contains(body, "ADMIN") != admin {
			t.Fatalf("admin=%v: admin items shown=%v", admin, !admin)
		}
		if !strings.Contains(body, `<a href="/console/keys" aria-current="page">`) {
			t.Fatal("the current page is not marked in the sidebar")
		}
	}
}

func TestDashboardRows(t *testing.T) {
	view := dashboard(
		[]catalog.Summary{{ID: "tasks", Name: "Tasks"}},
		[]db.Submission{{ID: 1, Slug: "tasks", Status: "pending"}, {ID: 2, Slug: "tasks", Status: "approved"}, {ID: 3, Slug: "timer", Status: "draft"}},
		map[string]int64{"tasks": 8410},
	)
	if len(view.Apps) != 1 || view.Apps[0].Installs != 8410 || view.Waiting != 1 || len(view.Submissions) != 2 {
		t.Fatalf("unexpected dashboard %+v", view)
	}
}

func TestQueueRowsWhat(t *testing.T) {
	rows := queueRows([]db.Submission{
		{Release: &catalog.PreparedRelease{Input: catalog.ReleaseInput{Licence: "GPL-2.0"}}},
		{BaseListed: true, Release: &catalog.PreparedRelease{Capabilities: []string{"Location", "ReadUserData"}},
			PreviousCapabilities: []string{"ReadUserData"}},
		{BaseListed: true},
	})
	if rows[0].What != "new · GPL-2.0" || rows[1].What != "update" || len(rows[1].Added) != 1 || rows[1].Added[0] != "Location" ||
		rows[2].What != "listing edit" {
		t.Fatalf("unexpected rows %+v", rows)
	}
}

type reviewsWorkflow struct {
	Workflow
	app   string
	after *db.ReviewCursor
	many  bool
}

func (f *reviewsWorkflow) OwnedApps(context.Context, int64) ([]catalog.Summary, error) {
	return []catalog.Summary{{ID: "mine", Name: "Mine"}}, nil
}

func (f *reviewsWorkflow) DeveloperReviews(_ context.Context, _ int64, app string, after *db.ReviewCursor) ([]db.OwnerReview, error) {
	f.app, f.after = app, after
	if !f.many {
		return []db.OwnerReview{{AppID: "mine", Stars: 5, Text: "Great"}}, nil
	}
	reviews := make([]db.OwnerReview, db.ReviewPage+1)
	for i := range reviews {
		key := bytes.Repeat([]byte{byte(i)}, 32)
		reviews[i] = db.OwnerReview{AppID: "mine", Key: key, Device: "0000", UpdatedAt: time.UnixMicro(int64(1e15 - i))}
	}
	return reviews, nil
}

func TestOwnerReviewsPages(t *testing.T) {
	flow := &reviewsWorkflow{many: true}
	site := New(&fakeCatalogue{}, flow)
	rec := httptest.NewRecorder()
	site.ownerReviews(rec, httptest.NewRequest(http.MethodGet, "/console/reviews?app=mine", nil))
	older := regexp.MustCompile(`href="/console/reviews\?app=mine&amp;before=([A-Za-z0-9_-]+)"`).FindStringSubmatch(rec.Body.String())
	if rec.Code != http.StatusOK || older == nil || strings.Count(rec.Body.String(), "review-item") != db.ReviewPage {
		t.Fatalf("first page: %d, older link %v", rec.Code, older)
	}
	rec = httptest.NewRecorder()
	site.ownerReviews(rec, httptest.NewRequest(http.MethodGet, "/console/reviews?app=mine&before="+older[1], nil))
	last := bytes.Repeat([]byte{db.ReviewPage - 1}, 32)
	if rec.Code != http.StatusOK || flow.after == nil || flow.after.AppID != "mine" || !bytes.Equal(flow.after.Key, last) ||
		flow.after.UpdatedAt.UnixMicro() != 1e15-(db.ReviewPage-1) {
		t.Fatalf("cursor did not round-trip: %d %+v", rec.Code, flow.after)
	}
	for _, bad := range []string{"x", "bm90fGEgY3Vyc29y"} {
		rec = httptest.NewRecorder()
		site.ownerReviews(rec, httptest.NewRequest(http.MethodGet, "/console/reviews?before="+bad, nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("bad cursor %q: %d", bad, rec.Code)
		}
	}
}

func TestOwnerReviewsOnlyForOwnApps(t *testing.T) {
	flow := &reviewsWorkflow{}
	site := New(&fakeCatalogue{}, flow)
	for _, tc := range []struct {
		query  string
		status int
	}{{"?app=other", http.StatusNotFound}, {"?app=mine", http.StatusOK}, {"", http.StatusOK}} {
		flow.app = "unset"
		rec := httptest.NewRecorder()
		site.ownerReviews(rec, httptest.NewRequest(http.MethodGet, "/console/reviews"+tc.query, nil))
		if rec.Code != tc.status {
			t.Fatalf("%q: status %d, want %d", tc.query, rec.Code, tc.status)
		}
		if tc.status == http.StatusNotFound && flow.app != "unset" {
			t.Fatal("read reviews of an app the developer does not own")
		}
	}
}

func TestAssetURLsCarryTheContentHash(t *testing.T) {
	rec := httptest.NewRecorder()
	render(rec, http.StatusOK, "keys", page{Title: "Keys", Console: true, Login: "dev", Data: keysPage{}})
	url := AssetURL("store.css")
	if !strings.HasPrefix(url, "/store-assets/store.css?v=") || len(url) != len("/store-assets/store.css?v=")+10 ||
		!strings.Contains(rec.Body.String(), `href="`+url+`"`) {
		t.Fatalf("page does not link the versioned stylesheet %q", url)
	}
	mux := http.NewServeMux()
	New(&fakeCatalogue{}, nil).RegisterPublic(mux)
	served := httptest.NewRecorder()
	mux.ServeHTTP(served, httptest.NewRequest(http.MethodGet, url, nil))
	if served.Code != http.StatusOK || !strings.Contains(served.Body.String(), "--accent") {
		t.Fatalf("versioned stylesheet not served: %d", served.Code)
	}
}

func TestDeveloperPageShowsAdminControlsByRole(t *testing.T) {
	plain := db.Developer{ID: 7, Login: "dev"}
	granted := db.Developer{ID: 7, Login: "dev", Admin: true}
	for _, entry := range []struct {
		name        string
		viewerOwner bool
		view        developerPage
		want, not   []string
	}{
		{"owner's own page", true, developerPage{Developer: plain, Owner: true, Admin: true, Protected: true},
			[]string{"Store owner", "admin-chip"}, []string{"/suspend", "/admin"}},
		{"owner on a developer", true, developerPage{Developer: plain},
			[]string{`value="grant"`, `/console/developers/7/suspend`}, []string{"Store owner", "admin-chip\">ADMIN</span></h1>"}},
		{"owner on an admin", true, developerPage{Developer: granted, Admin: true},
			[]string{`value="revoke"`, "/suspend", "ADMIN"}, nil},
		{"admin on an admin", false, developerPage{Developer: granted, Admin: true, Protected: true},
			[]string{"ADMIN"}, []string{"/suspend", "/admin"}},
		{"admin on a developer", false, developerPage{Developer: plain},
			[]string{"/suspend"}, []string{"/admin"}},
	} {
		t.Run(entry.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			render(rec, http.StatusOK, "developer", page{Console: true, Admin: true, Owner: entry.viewerOwner, Data: entry.view})
			body := rec.Body.String()
			for _, want := range entry.want {
				if !strings.Contains(body, want) {
					t.Errorf("missing %q", want)
				}
			}
			for _, not := range entry.not {
				if strings.Contains(body, not) {
					t.Errorf("unexpected %q", not)
				}
			}
		})
	}
}

func TestSISLanguageNames(t *testing.T) {
	if got := sisLangs([]uint32{1, 93, 999}); got != "en, uk, lang 999" {
		t.Fatalf("sisLangs = %q", got)
	}
}

// The server streams a release upload and needs every text field before the file (upload.go).
func TestReleaseFormSendsFieldsBeforeTheFile(t *testing.T) {
	rec := httptest.NewRecorder()
	render(rec, http.StatusOK, "release", page{Console: true, Data: describeReview(db.Submission{ID: 3, Slug: "x"}, false)})
	body := rec.Body.String()
	file := strings.Index(body, `name="file"`)
	for _, field := range []string{`name="notes"`, `name="source"`, `name="licence"`, `name="proof"`} {
		if at := strings.Index(body, field); at < 0 || file < at {
			t.Errorf("%s must come before the package input", field)
		}
	}
}

func TestDetailWhatsNewAndUnverifiedSource(t *testing.T) {
	newest := catalog.Release{Version: "1.2.3", Notes: "Adds dark mode.", Source: "https://github.com/octo/notes/tree/abc"}
	for _, verified := range []bool{false, true} {
		newest.SourceVerified = verified
		rec := httptest.NewRecorder()
		render(rec, http.StatusOK, "detail", page{Title: "Notes", Data: detailPage{
			App:    catalog.Detail{Summary: catalog.Summary{ID: "notes", Name: "Notes"}, Releases: []catalog.Release{newest}},
			Newest: &newest, Source: newest.Source}})
		body := rec.Body.String()
		if !strings.Contains(body, "What's new") || !strings.Contains(body, "Adds dark mode.") ||
			!strings.Contains(body, `href="https://github.com/octo/notes/tree/abc"`) || strings.Contains(body, "not verified") == verified {
			t.Fatalf("verified=%v: %s", verified, body)
		}
	}
}
