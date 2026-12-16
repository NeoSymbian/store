// SPDX-License-Identifier: Apache-2.0

package web

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/NeoSymbian/store/server/internal/npk"
)

// UploadHeader carries "<unix seconds>.<hex Ed25519 signature>" (db.UploadMessage) on a build's upload.
const UploadHeader = "X-Neo-Upload"

// LicenceHeader and SourceHeader say what a build publishes (ST16): the SPDX licence and
// https://github.com/NeoSymbian/<repo>/tree/<commit>. A built-in app's first release makes its listing from them.
const (
	LicenceHeader = "X-Neo-Licence"
	SourceHeader  = "X-Neo-Source"
)

// MachineUpload serves POST /v1/dev/releases?channel=dev: an .npk from a build, signed by the package's key (NS18).
// It needs no console session, so it is registered beside the phone API.
func (s *Site) MachineUpload(now func() time.Time) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		stamp, sigText, ok := strings.Cut(r.Header.Get(UploadHeader), ".")
		ts, err := strconv.ParseInt(stamp, 10, 64)
		sig, sigErr := hex.DecodeString(sigText)
		if !ok || err != nil || sigErr != nil || len(sig) != 64 {
			machineError(w, http.StatusUnauthorized, "send "+UploadHeader+": <unix seconds>.<hex signature>")
			return
		}
		body := http.MaxBytesReader(w, r.Body, npk.MaxPackage)
		source := db.MachineSource{Licence: r.Header.Get(LicenceHeader), URL: r.Header.Get(SourceHeader)}
		result, err := s.workflow.MachineRelease(r.Context(), body, r.URL.Query().Get("channel"), ts, sig, now(), source)
		if err != nil {
			status := reviewStatus(err)
			message := err.Error()
			if status == http.StatusInternalServerError {
				slog.Error("Store machine upload failed", "error", err)
				message = "the store could not complete this upload"
			}
			machineError(w, status, message)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(result)
	})
}

func machineError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func (s *Site) devReleases(w http.ResponseWriter, r *http.Request) {
	releases, err := s.workflow.DevReleases(r.Context())
	if err != nil {
		consoleError(w, r, err)
		return
	}
	render(w, http.StatusOK, "dev-releases", consolePage(r, "Dev releases", "dev", releases))
}

func (s *Site) promote(w http.ResponseWriter, r *http.Request) {
	code, err := strconv.ParseUint(r.PostFormValue("code"), 10, 64)
	if err != nil {
		err = errors.Join(db.ErrReviewInvalid, err)
	} else {
		err = s.workflow.Promote(r.Context(), auth.Current(r).ID, r.PostFormValue("app"), r.PostFormValue("abi"), code)
	}
	if err != nil {
		consoleError(w, r, err)
		return
	}
	http.Redirect(w, r, "/console/dev", http.StatusSeeOther)
}
