// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/NeoSymbian/store/server/internal/catalog"
)

const (
	downloadTimeout     = 30 * time.Minute
	downloadIdleTimeout = 30 * time.Second
)

func (s *server) download(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	digest := r.PathValue("sha256")
	if !validDigest(digest) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), downloadTimeout)
	defer cancel()
	pkg, err := s.repo.Download(ctx, digest)
	if err != nil {
		writeFailure(w, err)
		return
	}
	if pkg.SHA256 != digest || pkg.Size <= 0 || (pkg.Format != "sis" && pkg.Format != "sisx" && pkg.Format != "npk") {
		writeFailure(w, errors.New("invalid package download metadata"))
		return
	}
	content, size, err := s.blobs.OpenPackage(ctx, digest)
	if err != nil {
		writeFailure(w, err)
		return
	}
	defer content.Close()
	if size != pkg.Size {
		writeFailure(w, errors.New("package size does not match the approved release"))
		return
	}

	contentType := catalog.PackageMIME
	if pkg.Format == "npk" {
		contentType = catalog.NPKMIME
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{
		"filename": pkg.AppID + "-" + pkg.Version + "." + pkg.Format,
	}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("ETag", `"`+digest+`"`)

	writer := &downloadWriter{ResponseWriter: w, controller: http.NewResponseController(w)}
	served := singleRangeRequest(r, size)
	http.ServeContent(writer, served, "", time.Time{}, content)
	if r.Method == http.MethodGet && (writer.status == http.StatusOK ||
		(writer.status == http.StatusPartialContent && rangeFromStart(served.Header.Get("Range")))) {
		// After the response: the client may be gone, but its download start still counts.
		countCtx, done := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
		defer done()
		if err := s.repo.CountDownload(countCtx, digest); err != nil {
			slog.Warn("count download", "sha256", digest, "error", err)
		}
	}
}

// rangeFromStart reports a single range that begins at byte 0: a new download, not a resume.
// shortcut: counts download starts, not unique devices or completed installs; switch to device-signed install pings with the ST8 phone side.
func rangeFromStart(header string) bool {
	unit, spec, ok := strings.Cut(header, "=")
	start, _, _ := strings.Cut(spec, "-")
	return ok && strings.EqualFold(unit, "bytes") && strings.TrimSpace(start) == "0"
}

// ServeContent handles byte ranges and validators. ST1 supports one range per
// GET, so ignore other units, multipart requests, and ranges on HEAD.
func singleRangeRequest(r *http.Request, size int64) *http.Request {
	values := r.Header.Values("Range")
	if len(values) == 0 {
		return r
	}
	unit, spec, ok := strings.Cut(values[0], "=")
	if r.Method != http.MethodGet || len(values) != 1 || !ok ||
		!strings.EqualFold(unit, "bytes") || strings.Contains(spec, ",") {
		clone := r.Clone(r.Context())
		clone.Header.Del("Range")
		return clone
	}

	// A zero-byte suffix is unsatisfiable. Give ServeContent an equivalent
	// out-of-bounds range so it still applies If-Range before choosing 416.
	if suffix, ok := strings.CutPrefix(strings.TrimSpace(spec), "-"); ok {
		suffix = strings.TrimSpace(suffix)
		if suffix != "" && strings.Trim(suffix, "0") == "" {
			spec = strconv.FormatInt(size, 10) + "-"
		}
	}
	rangeHeader := "bytes=" + spec
	if rangeHeader == values[0] {
		return r
	}
	clone := r.Clone(r.Context())
	clone.Header.Set("Range", rangeHeader)
	return clone
}

// Replace the server's absolute write deadline with a deadline refreshed
// around each write. A phone downloading steadily can run beyond 30 seconds.
type downloadWriter struct {
	http.ResponseWriter
	controller *http.ResponseController
	status     int
}

func (w *downloadWriter) WriteHeader(status int) {
	_ = w.refreshDeadline()
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *downloadWriter) Write(data []byte) (int, error) {
	if err := w.refreshDeadline(); err != nil {
		return 0, err
	}
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(data)
}

func (w *downloadWriter) refreshDeadline() error {
	err := w.controller.SetWriteDeadline(time.Now().Add(downloadIdleTimeout))
	if errors.Is(err, http.ErrNotSupported) {
		return nil
	}
	return err
}
