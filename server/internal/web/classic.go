// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/NeoSymbian/store/server/internal/db"
)

// Classic is the console's side of the classic catalogue (ST20): grade proposals (NS24) and hidden listings (NS23).
// The database Workflow implements it; a console without it doesn't show these pages.
type Classic interface {
	SetHidden(ctx context.Context, adminID int64, appID string, hidden bool, note string) error
	HiddenApps(ctx context.Context) ([]string, error)
	GradeProposals(ctx context.Context) ([]db.GradeProposal, error)
	DecideGrade(ctx context.Context, ownerID, id int64, approve bool) error
}

func (s *Site) registerClassic(mux *http.ServeMux, login *auth.Auth) {
	classic, ok := s.workflow.(Classic)
	if !ok {
		return
	}
	s.classic = classic
	mux.Handle("GET /console/hidden", login.Admin(http.HandlerFunc(s.hidden)))
	mux.Handle("POST /console/hidden", login.Admin(http.HandlerFunc(s.setHidden)))
	mux.Handle("GET /console/grades", login.Owner(http.HandlerFunc(s.grades)))
	mux.Handle("POST /console/grades/{id}", login.Owner(http.HandlerFunc(s.decideGrade)))
}

func (s *Site) hidden(w http.ResponseWriter, r *http.Request) {
	apps, err := s.classic.HiddenApps(r.Context())
	if err != nil {
		consoleError(w, r, err)
		return
	}
	render(w, http.StatusOK, "hidden", consolePage(r, "Hidden apps", "hidden", apps))
}

// setHidden hides (action=hide) or lists again (action=show) the app named in the form; return names the page to go
// back to (a report's page, or the list).
func (s *Site) setHidden(w http.ResponseWriter, r *http.Request) {
	action := r.PostFormValue("action")
	if action != "hide" && action != "show" {
		consoleError(w, r, db.ErrReviewInvalid)
		return
	}
	err := s.classic.SetHidden(r.Context(), auth.Current(r).ID, strings.TrimSpace(r.PostFormValue("app")),
		action == "hide", strings.TrimSpace(r.PostFormValue("note")))
	if err != nil {
		consoleError(w, r, err)
		return
	}
	target := "/console/hidden"
	if back := r.PostFormValue("return"); strings.HasPrefix(back, "/console/") && !strings.HasPrefix(back, "//") {
		target = back
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Site) grades(w http.ResponseWriter, r *http.Request) {
	items, err := s.classic.GradeProposals(r.Context())
	if err != nil {
		consoleError(w, r, err)
		return
	}
	render(w, http.StatusOK, "grades", consolePage(r, "Grades", "grades", items))
}

func (s *Site) decideGrade(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	decision := r.PostFormValue("decision")
	if err != nil || (decision != "approve" && decision != "reject") {
		consoleError(w, r, db.ErrReviewInvalid)
		return
	}
	if err := s.classic.DecideGrade(r.Context(), auth.Current(r).ID, id, decision == "approve"); err != nil {
		consoleError(w, r, err)
		return
	}
	http.Redirect(w, r, "/console/grades", http.StatusSeeOther)
}
