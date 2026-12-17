// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/NeoSymbian/store/server/internal/reports"
)

// ReportList is the console's read side of app reports (NS23); *db.DB implements it.
type ReportList interface {
	AppReports(ctx context.Context, status, kind string) ([]db.AppReport, error)
	AppReport(ctx context.Context, tracker, token string, checkToken bool) (db.AppReport, error)
}

// WithReports turns on app reports: the form on every app page, the status pages and the console's queue.
func (s *Site) WithReports(desk *reports.Desk, list ReportList) *Site {
	s.desk, s.reportList = desk, list
	return s
}

type reportForm struct {
	App, Name, Kind, Email, Text string
	Kinds                        []string
	KindNames                    map[string]string
	Problem                      string
}

type statusPage struct {
	Report    db.AppReport
	Token     string
	KindNames map[string]string
	Statuses  []string
}

type appReportsPage struct {
	Reports         []db.AppReport
	Status, Kind    string
	Statuses, Kinds []string
	KindNames       map[string]string
}

func (s *Site) registerReportPages(mux *http.ServeMux) {
	if s.desk == nil {
		return
	}
	mux.HandleFunc("GET /apps/{slug}/report", s.reportFormPage)
	mux.HandleFunc("POST /apps/{slug}/report", s.sendReport)
	mux.HandleFunc("GET /r/{tracker}", s.reportStatus)
	mux.HandleFunc("POST /r/{tracker}", s.reportReply)
}

func (s *Site) reportFormPage(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	detail, err := s.catalogue.Detail(r.Context(), slug, "")
	if !validSlug(slug) || err != nil {
		s.publicError(w, http.StatusNotFound, "This app is unavailable.")
		return
	}
	kind := r.URL.Query().Get("kind")
	if !slices.Contains(db.ReportKinds, kind) {
		kind = "broken"
	}
	s.renderReportForm(w, http.StatusOK, reportForm{App: slug, Name: detail.Name, Kind: kind})
}

func (s *Site) renderReportForm(w http.ResponseWriter, status int, form reportForm) {
	form.Kinds, form.KindNames = db.ReportKinds, reports.KindNames
	render(w, status, "report-form", page{Title: "Report " + form.App, Console: s.workflow != nil, Data: form})
}

// clientSource names the sender for the report rate limit: Cloudflare's client address, else the connection's.
func clientSource(r *http.Request) []byte {
	if ip := net.ParseIP(r.Header.Get("CF-Connecting-IP")); ip != nil {
		return []byte("ip:" + ip.String())
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return []byte("ip:" + host)
}

func (s *Site) sendReport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	form := reportForm{App: r.PathValue("slug"), Kind: r.PostFormValue("kind"), Name: r.PostFormValue("name"),
		Email: strings.TrimSpace(r.PostFormValue("email")), Text: r.PostFormValue("text")}
	if r.PostFormValue("website") != "" { // the honeypot: people leave it empty
		s.publicError(w, http.StatusBadRequest, "The report could not be sent.")
		return
	}
	_, status, err := s.desk.Create(r.Context(), db.NewReport{App: form.App, Kind: form.Kind, Name: form.Name,
		Email: form.Email, Text: form.Text, Via: "web", Source: clientSource(r)})
	switch {
	case errors.Is(err, db.ErrReviewInvalid):
		form.Problem = strings.TrimPrefix(err.Error(), db.ErrReviewInvalid.Error()+": ")
		s.renderReportForm(w, http.StatusBadRequest, form)
	case errors.Is(err, db.ErrReviewNotFound):
		s.publicError(w, http.StatusNotFound, "This app is unavailable.")
	case errors.Is(err, db.ErrReviewQuota):
		s.publicError(w, http.StatusTooManyRequests, "Too many reports from here in the last hour. Try again later.")
	case err != nil:
		s.publicError(w, http.StatusServiceUnavailable, "The Store is temporarily unavailable.")
	default:
		http.Redirect(w, r, strings.TrimPrefix(status, s.desk.Origin), http.StatusSeeOther)
	}
}

func (s *Site) reportStatus(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("t")
	report, err := s.reportList.AppReport(r.Context(), r.PathValue("tracker"), token, true)
	if err != nil || token == "" {
		s.publicError(w, http.StatusNotFound, "No report with this tracker and link. Check the link in your mail.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	render(w, http.StatusOK, "report-status", page{Title: report.Tracker, Console: s.workflow != nil,
		Data: statusPage{Report: report, Token: token, KindNames: reports.KindNames}})
}

func (s *Site) reportReply(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	tracker, token := r.PathValue("tracker"), r.PostFormValue("t")
	report, err := s.reportList.AppReport(r.Context(), tracker, token, true)
	if err != nil || token == "" {
		s.publicError(w, http.StatusNotFound, "No report with this tracker and link.")
		return
	}
	if err := s.desk.RequesterReply(r.Context(), report.Tracker, "web", r.PostFormValue("text")); err != nil {
		s.publicError(w, http.StatusBadRequest, "The reply could not be added. It needs text, at most 5000 bytes.")
		return
	}
	http.Redirect(w, r, strings.TrimPrefix(s.desk.StatusURL(report.Tracker, token), s.desk.Origin), http.StatusSeeOther)
}

// The console side.

func (s *Site) registerReportConsole(mux *http.ServeMux, login *auth.Auth) {
	if s.desk == nil {
		return
	}
	mux.Handle("GET /console/app-reports", login.Admin(http.HandlerFunc(s.appReports)))
	mux.Handle("GET /console/app-reports/{tracker}", login.Admin(http.HandlerFunc(s.appReport)))
	mux.Handle("POST /console/app-reports/{tracker}", login.Admin(http.HandlerFunc(s.answerReport)))
}

func (s *Site) appReports(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status, kind := q.Get("status"), q.Get("kind")
	if (status != "" && !slices.Contains(db.ReportStatuses, status)) || (kind != "" && !slices.Contains(db.ReportKinds, kind)) {
		consoleError(w, r, db.ErrReviewInvalid)
		return
	}
	items, err := s.reportList.AppReports(r.Context(), status, kind)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	render(w, http.StatusOK, "app-reports", consolePage(r, "App reports", "app-reports", appReportsPage{
		Reports: items, Status: status, Kind: kind, Statuses: db.ReportStatuses, Kinds: db.ReportKinds, KindNames: reports.KindNames}))
}

func (s *Site) appReport(w http.ResponseWriter, r *http.Request) {
	report, err := s.reportList.AppReport(r.Context(), r.PathValue("tracker"), "", false)
	if err != nil {
		consoleError(w, r, err)
		return
	}
	render(w, http.StatusOK, "app-report", consolePage(r, report.Tracker, "app-reports", statusPage{
		Report: report, KindNames: reports.KindNames, Statuses: db.ReportStatuses}))
}

// answerReport adds the store's message (mailed to the requester) and sets the status.
func (s *Site) answerReport(w http.ResponseWriter, r *http.Request) {
	tracker, status := r.PathValue("tracker"), r.PostFormValue("status")
	if !slices.Contains(db.ReportStatuses, status) {
		consoleError(w, r, db.ErrReviewInvalid)
		return
	}
	if err := s.desk.StoreReply(r.Context(), tracker, r.PostFormValue("text"), status); err != nil {
		consoleError(w, r, err)
		return
	}
	http.Redirect(w, r, "/console/app-reports/"+strings.ToUpper(tracker), http.StatusSeeOther)
}
