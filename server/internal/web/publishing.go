// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/db"
)

// Publishing is the console's side of publishing from a repo's CI (ST18) and of testers (ST19). The database
// implements it; a console without it doesn't show the Publishing page.
type Publishing interface {
	RepoLinks(ctx context.Context, githubID int64) ([]db.RepoLink, error)
	AddRepoLink(ctx context.Context, link db.RepoLink) (int64, error)
	RemoveRepoLink(ctx context.Context, owner, id int64) error
	AddCIKey(ctx context.Context, owner, link int64, pub []byte, label string) error
	Tokens(ctx context.Context, githubID int64) ([]db.APIToken, error)
	NewToken(ctx context.Context, githubID int64, apps, channels []string, days int, label string) (int64, string, error)
	RevokeToken(ctx context.Context, owner, id int64) error
	InviteCodes(ctx context.Context, app string) ([]db.InviteCode, error)
	NewInviteCode(ctx context.Context, githubID int64, app string, days int) (db.InviteCode, error)
	RevokeInviteCode(ctx context.Context, githubID, id int64) error
}

// GitHubAPI is where the console looks up a repository's numeric id.
const GitHubAPI = "https://api.github.com"

// WithPublishing turns the Publishing page on; githubAPI is GitHubAPI, or a test server.
func (s *Site) WithPublishing(p Publishing, githubAPI string) *Site {
	s.publishing, s.githubAPI = p, githubAPI
	return s
}

type linkRow struct {
	db.RepoLink
	Keys []db.DevKey
}

type publishingPage struct {
	App catalog.Summary
	// Apps are the developer's NeoSymbian apps: a link or a token may cover several.
	Apps   []catalog.Summary
	Links  []linkRow
	Tokens []db.APIToken
	Codes  []db.InviteCode
	// Token is a token just made, shown this once.
	Token string
}

func (s *Site) registerPublishing(mux *http.ServeMux, login *auth.Auth) {
	if s.publishing == nil {
		return
	}
	for route, handler := range map[string]http.HandlerFunc{
		"GET /console/publishing":                                 s.publishingPick,
		"GET /console/apps/{app}/publishing":                      s.publishingApp,
		"POST /console/apps/{app}/publishing/links":               s.addLink,
		"POST /console/apps/{app}/publishing/links/{id}/remove":   s.removeLink,
		"POST /console/apps/{app}/publishing/links/{id}/keys":     s.addCIKey,
		"POST /console/apps/{app}/publishing/keys/{id}/revoke":    s.revokeCIKey,
		"POST /console/apps/{app}/publishing/tokens":              s.newToken,
		"POST /console/apps/{app}/publishing/tokens/{id}/revoke":  s.revokeToken,
		"POST /console/apps/{app}/publishing/testers":             s.newInviteCode,
		"POST /console/apps/{app}/publishing/testers/{id}/revoke": s.revokeInviteCode,
	} {
		mux.Handle(route, login.Require(handler))
	}
}

// neoApps lists the actor's NeoSymbian apps; with app set, it must be one of them.
func (s *Site) neoApps(r *http.Request, app string) ([]catalog.Summary, catalog.Summary, error) {
	owned, err := s.workflow.OwnedApps(r.Context(), auth.Current(r).ID)
	if err != nil {
		return nil, catalog.Summary{}, err
	}
	owned = slices.DeleteFunc(owned, func(a catalog.Summary) bool { return a.Platform != "neo" })
	if app == "" {
		return owned, catalog.Summary{}, nil
	}
	i := slices.IndexFunc(owned, func(a catalog.Summary) bool { return a.ID == app })
	if i < 0 {
		return nil, catalog.Summary{}, db.ErrReviewNotFound
	}
	return owned, owned[i], nil
}

func (s *Site) publishingPick(w http.ResponseWriter, r *http.Request) {
	apps, _, err := s.neoApps(r, "")
	if err != nil {
		consoleError(w, r, err)
		return
	}
	render(w, http.StatusOK, "publishing-pick", consolePage(r, "Publishing", "publishing", apps))
}

func (s *Site) publishingApp(w http.ResponseWriter, r *http.Request) {
	s.renderPublishing(w, r, "")
}

func (s *Site) renderPublishing(w http.ResponseWriter, r *http.Request, token string) {
	ctx, actor := r.Context(), auth.Current(r).ID
	apps, app, err := s.neoApps(r, r.PathValue("app"))
	if err != nil {
		consoleError(w, r, err)
		return
	}
	view := publishingPage{App: app, Apps: apps, Token: token}
	links, err := s.publishing.RepoLinks(ctx, actor)
	var keys []db.DevKey
	if err == nil {
		keys, err = s.workflow.Keys(ctx, actor)
	}
	if err == nil {
		view.Codes, err = s.publishing.InviteCodes(ctx, app.ID)
	}
	if err == nil {
		view.Tokens, err = s.publishing.Tokens(ctx, actor)
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	for _, link := range links {
		if link.RemovedAt == nil && slices.Contains(link.Apps, app.ID) {
			row := linkRow{RepoLink: link}
			for _, key := range keys {
				if key.LinkID != nil && *key.LinkID == link.ID {
					row.Keys = append(row.Keys, key)
				}
			}
			view.Links = append(view.Links, row)
		}
	}
	view.Tokens = slices.DeleteFunc(view.Tokens, func(t db.APIToken) bool { return !slices.Contains(t.Apps, app.ID) })
	render(w, http.StatusOK, "publishing", consolePage(r, "Publishing", "publishing", view))
}

func (s *Site) backToPublishing(w http.ResponseWriter, r *http.Request, err error) {
	if err != nil {
		consoleError(w, r, err)
		return
	}
	http.Redirect(w, r, "/console/apps/"+r.PathValue("app")+"/publishing", http.StatusSeeOther)
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		return 0, db.ErrReviewNotFound
	}
	return id, nil
}

// formApps is the form's app checkboxes, or the page's app.
func formApps(r *http.Request) []string {
	if apps := r.PostForm["app"]; len(apps) > 0 {
		return apps
	}
	return []string{r.PathValue("app")}
}

var repoName = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// repositoryID asks GitHub for a public repository's numeric id and canonical name.
func (s *Site) repositoryID(ctx context.Context, name string) (int64, string, error) {
	owner, repo, _ := strings.Cut(name, "/")
	if !repoName.MatchString(name) || strings.Trim(owner, ".") == "" || strings.Trim(repo, ".") == "" {
		return 0, "", fmt.Errorf("%w: give the repository as owner/repo", db.ErrReviewInvalid)
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.githubAPI+"/repos/"+name, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, "", fmt.Errorf("%w: GitHub did not answer; try again", db.ErrReviewInvalid)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return 0, "", fmt.Errorf("%w: GitHub has no public repository %s", db.ErrReviewInvalid, name)
	}
	var found struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&found) != nil ||
		found.ID <= 0 || !repoName.MatchString(found.FullName) {
		return 0, "", fmt.Errorf("%w: GitHub answered %d for %s; try again", db.ErrReviewInvalid, resp.StatusCode, name)
	}
	return found.ID, found.FullName, nil
}

func (s *Site) addLink(w http.ResponseWriter, r *http.Request) {
	id, name, err := s.repositoryID(r.Context(), strings.TrimSpace(r.PostFormValue("repository")))
	if err == nil {
		_, err = s.publishing.AddRepoLink(r.Context(), db.RepoLink{GitHubID: auth.Current(r).ID, Repository: name,
			RepositoryID: id, Workflow: strings.TrimSpace(r.PostFormValue("workflow")),
			DevBranch: strings.TrimSpace(r.PostFormValue("dev_branch")), Stable: strings.TrimSpace(r.PostFormValue("stable_env")),
			Apps: formApps(r)})
	}
	s.backToPublishing(w, r, err)
}

func (s *Site) removeLink(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err == nil {
		err = s.publishing.RemoveRepoLink(r.Context(), auth.Current(r).ID, id)
	}
	s.backToPublishing(w, r, err)
}

func (s *Site) addCIKey(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	var pub []byte
	if err == nil {
		pub, err = db.ParsePublicKey(r.PostFormValue("pubkey"))
	}
	if err == nil {
		err = s.publishing.AddCIKey(r.Context(), auth.Current(r).ID, id, pub, r.PostFormValue("label"))
	}
	s.backToPublishing(w, r, err)
}

func (s *Site) revokeCIKey(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err == nil {
		err = s.workflow.RevokeKey(r.Context(), auth.Current(r).ID, false, id)
	}
	s.backToPublishing(w, r, err)
}

func (s *Site) newToken(w http.ResponseWriter, r *http.Request) {
	days, err := strconv.Atoi(r.PostFormValue("days"))
	if err != nil {
		consoleError(w, r, fmt.Errorf("%w: the days must be a number from 1 to 365", db.ErrReviewInvalid))
		return
	}
	_, token, err := s.publishing.NewToken(r.Context(), auth.Current(r).ID, formApps(r), r.PostForm["channel"], days,
		r.PostFormValue("label"))
	if err != nil {
		consoleError(w, r, err)
		return
	}
	s.renderPublishing(w, r, token)
}

func (s *Site) revokeToken(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err == nil {
		err = s.publishing.RevokeToken(r.Context(), auth.Current(r).ID, id)
	}
	s.backToPublishing(w, r, err)
}

func (s *Site) newInviteCode(w http.ResponseWriter, r *http.Request) {
	days := 0
	var err error
	if text := strings.TrimSpace(r.PostFormValue("days")); text != "" {
		if days, err = strconv.Atoi(text); err != nil || days < 1 {
			err = fmt.Errorf("%w: the days must be a number from 1 to 365, or empty", db.ErrReviewInvalid)
		}
	}
	if err == nil {
		_, err = s.publishing.NewInviteCode(r.Context(), auth.Current(r).ID, r.PathValue("app"), days)
	}
	s.backToPublishing(w, r, err)
}

func (s *Site) revokeInviteCode(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err == nil {
		err = s.publishing.RevokeInviteCode(r.Context(), auth.Current(r).ID, id)
	}
	s.backToPublishing(w, r, err)
}
