// SPDX-License-Identifier: Apache-2.0

// Package api serves the store's public phone API.
package api

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/reports"
)

type Repository interface {
	Index(ctx context.Context, t catalog.Target) ([]catalog.Summary, error)
	Generation(ctx context.Context) (int64, error)
	Ping(ctx context.Context) error
	Detail(ctx context.Context, id, channel string, testers ...string) (catalog.Detail, error)
	Featured(ctx context.Context) (catalog.Featured, error)
	Categories(ctx context.Context) ([]catalog.Category, error)
	Search(ctx context.Context, query string) ([]catalog.Summary, error)
	PublishedMedia(ctx context.Context, sha string) (catalog.Media, error)
	Download(ctx context.Context, sha string) (catalog.PackageDownload, error)
	CountDownload(ctx context.Context, sha string) error
	Rate(ctx context.Context, r catalog.Rating) error
	Report(ctx context.Context, appID string, reviewed, reporter []byte, reason string) error
	Reviews(ctx context.Context, appID, sort, cursor string) (catalog.ReviewPage, error)
	Updates(ctx context.Context, t catalog.Target, installed []catalog.Installed) ([]catalog.Update, error)
	TestApps(ctx context.Context, codes []string) ([]string, error)
}

type BlobStore interface {
	Get(ctx context.Context, sha string) (io.ReadCloser, error)
	OpenPackage(ctx context.Context, sha string) (io.ReadSeekCloser, int64, error)
}

type server struct {
	repo    Repository
	blobs   BlobStore
	signing ed25519.PrivateKey
	opts    Options
	indexes indexCache
	limits  *limiter
	now     func() time.Time
}

// Options configure the public API.
type Options struct {
	// TrustCFConnectingIP takes the client address from Cloudflare's CF-Connecting-IP header. Set it only when every
	// request arrives through the Cloudflare tunnel (production), never on a directly reachable port.
	TrustCFConnectingIP bool
	// Reports takes app reports from phones (NS23); nil turns POST /v1/apps/{id}/reports off.
	Reports *reports.Desk
}

// New creates the public phone API handler.
func New(repo Repository, blobs BlobStore, signingKey ed25519.PrivateKey, opts Options) http.Handler {
	s := &server{repo: repo, blobs: blobs, signing: signingKey, opts: opts, limits: newLimiter(), now: time.Now}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /v1/apps/{id}/reviews", s.reviews)
	mux.HandleFunc("POST /v1/apps/{id}/rating", s.rate)
	mux.HandleFunc("POST /v1/apps/{id}/reviews/{key}/report", s.report)
	if opts.Reports != nil {
		mux.HandleFunc("POST /v1/apps/{id}/reports", s.reportApp)
	}
	mux.HandleFunc("POST /v1/updates", s.updates)
	mux.HandleFunc("GET /v1/index", s.index)
	mux.HandleFunc("GET /v1/apps/{id}", s.detail)
	mux.HandleFunc("GET /v1/featured", s.featured)
	mux.HandleFunc("GET /v1/categories", s.categories)
	mux.HandleFunc("GET /v1/search", s.search)
	mux.HandleFunc("GET /img/{sha256}", s.image)
	mux.HandleFunc("GET /dl/{sha256}", s.download)
	return mux
}

func (s *server) detail(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store, no-transform")
	id := r.PathValue("id")
	if !utf8.ValidString(id) || strings.ContainsRune(id, 0) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	channel := r.URL.Query().Get("channel")
	if channel != "" && channel != catalog.ChannelStable && channel != catalog.ChannelDev {
		writeError(w, http.StatusBadRequest, "channel must be stable or dev")
		return
	}
	tests, ok := s.tests(w, r)
	if !ok {
		return
	}
	var testers []string
	if slices.Contains(tests, id) {
		testers = []string{id}
	}
	value, err := s.repo.Detail(r.Context(), id, channel, testers...)
	value.Screenshots = array(value.Screenshots)
	value.Releases = array(value.Releases)
	value.Capabilities = array(value.Capabilities)
	value.RatingHistogram = array(value.RatingHistogram)
	value.TopReviews = array(value.TopReviews)
	writeResult(w, value, err)
}

func (s *server) featured(w http.ResponseWriter, r *http.Request) {
	value, err := s.repo.Featured(r.Context())
	value.Banners = array(value.Banners)
	value.Collections = array(value.Collections)
	writeResult(w, value, err)
}

func (s *server) categories(w http.ResponseWriter, r *http.Request) {
	value, err := s.repo.Categories(r.Context())
	writeResult(w, array(value), err)
}

func (s *server) search(w http.ResponseWriter, r *http.Request) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	query := strings.TrimSpace(values.Get("q"))
	if err != nil || len(values["q"]) > 1 || len(query) > 512 ||
		!utf8.ValidString(query) || strings.ContainsRune(query, 0) {
		writeError(w, http.StatusBadRequest, "invalid search query")
		return
	}
	if query == "" {
		writeResult(w, []catalog.Summary{}, nil)
		return
	}
	value, err := s.repo.Search(r.Context(), query)
	writeResult(w, array(value), err)
}

func array[T any](value []T) []T {
	if value == nil {
		return []T{}
	}
	return value
}

func writeResult(w http.ResponseWriter, value any, err error) {
	if err != nil {
		writeFailure(w, err)
		return
	}
	body, err := json.Marshal(value)
	if err != nil {
		writeFailure(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func writeFailure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, catalog.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
		return
	case errors.Is(err, catalog.ErrStale):
		writeError(w, http.StatusConflict, err.Error())
		return
	case errors.Is(err, catalog.ErrBadCursor):
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	slog.Error("Store API request failed", "error", err)
	writeError(w, http.StatusInternalServerError, "internal server error")
}

func writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
	}{Error: message})
}
