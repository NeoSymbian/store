// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/db"
)

type appReportBody struct {
	Kind   string `json:"kind"`
	Text   string `json:"text"`
	Email  string `json:"email"`
	TS     int64  `json:"ts"`
	PubKey string `json:"pubkey"`
	Sig    string `json:"sig"`
}

type appReportReply struct {
	Tracker   string `json:"tracker"`
	StatusURL string `json:"status_url"`
}

// reportApp takes a phone's report on an app (NS23), signed with its ratings device key; it answers 201 with the
// tracker and the status page.
func (s *server) reportApp(w http.ResponseWriter, r *http.Request) {
	var body appReportBody
	if !s.decode(w, r, maxPostBody, &body) {
		return
	}
	app := r.PathValue("id")
	pub, sig, ok := keyAndSig(body.PubKey, body.Sig)
	switch {
	case !ok:
		writeError(w, http.StatusBadRequest, "pubkey and sig must be base64 Ed25519 values")
		return
	case !utf8.ValidString(body.Text) || strings.ContainsRune(body.Text, 0) || !utf8.ValidString(body.Email):
		writeError(w, http.StatusBadRequest, "text must be UTF-8 without NUL")
		return
	case !s.fresh(body.TS):
		writeError(w, http.StatusBadRequest, "ts must be the device's Unix time in seconds, within 10 minutes")
		return
	case !ed25519.Verify(pub, catalog.AppReportMessage(app, body.Kind, body.Email, body.TS, body.Text), sig):
		writeError(w, http.StatusBadRequest, "signature does not verify")
		return
	}
	report, status, err := s.opts.Reports.Create(r.Context(), db.NewReport{App: app, Kind: body.Kind, Email: body.Email,
		Text: body.Text, Via: "phone", Source: pub})
	switch {
	case errors.Is(err, db.ErrReviewInvalid):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrReviewNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, db.ErrReviewQuota):
		tooMany(w)
	case err != nil:
		writeFailure(w, err)
	default:
		reply, _ := json.Marshal(appReportReply{Tracker: report.Tracker, StatusURL: status})
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(reply)
	}
}
