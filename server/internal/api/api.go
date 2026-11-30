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
	"strings"
	"unicode/utf8"

	"github.com/NeoSymbian/store/server/internal/catalog"
)

type Repository interface {
	Index(ctx context.Context) ([]catalog.Summary, error)
	Detail(ctx context.Context, id string) (catalog.Detail, error)
	Featured(ctx context.Context) (catalog.Featured, error)
	Categories(ctx context.Context) ([]catalog.Category, error)
	Search(ctx context.Context, query string) ([]catalog.Summary, error)
	PublishedMedia(ctx context.Context, sha string) (catalog.Media, error)
	Download(ctx context.Context, sha string) (catalog.PackageDownload, error)
}

type BlobStore interface {
	Get(ctx context.Context, sha string) (io.ReadCloser, error)
	OpenPackage(ctx context.Context, sha string) (io.ReadSeekCloser, int64, error)
}

type server struct {
	repo    Repository
	blobs   BlobStore
	signing ed25519.PrivateKey
}

// New creates the public read-only handler.
func New(repo Repository, blobs BlobStore, signingKey ed25519.PrivateKey) http.Handler {
	s := &server{repo: repo, blobs: blobs, signing: signingKey}
	mux := http.NewServeMux()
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
	value, err := s.repo.Detail(r.Context(), id)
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
	if errors.Is(err, catalog.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not found")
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
