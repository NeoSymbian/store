// SPDX-License-Identifier: Apache-2.0

package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/NeoSymbian/store/server/internal/catalog"
)

const pageSize = 24

type Catalogue interface {
	Browse(ctx context.Context, query, kind, category string, offset, limit int) ([]catalog.Summary, error)
	Detail(ctx context.Context, slug, channel string, testers ...string) (catalog.Detail, error)
	Categories(ctx context.Context) ([]catalog.Category, error)
}

type cataloguePage struct {
	Query, Kind, Category string
	Results               []catalog.Summary
	Categories            []catalog.Category
	Previous, Next        string
}

type detailPage struct {
	App  catalog.Detail
	Text catalog.Text
	// Reports: the app page links to its report form (NS23).
	Reports bool
	// Newest is the newest release (its notes are "What's new"); Source its source link, when it has one (NS19).
	Newest *catalog.Release
	Source string
}

func (s *Site) RegisterPublic(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", s.browse)
	mux.HandleFunc("GET /apps/{slug}", s.appDetail)
	mux.HandleFunc("GET /store-assets/store.css", asset("store.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /store-assets/upload.js", asset("upload.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /store-assets/favicon.svg", asset("favicon.svg", "image/svg+xml"))
	mux.HandleFunc("GET /store-assets/inter.ttf", asset("inter.ttf", "font/ttf"))
	mux.HandleFunc("GET /store-assets/inter.ttf.license", asset("inter.ttf.license", "text/plain; charset=utf-8"))
	s.registerReportPages(mux)
}

func (s *Site) browse(w http.ResponseWriter, r *http.Request) {
	query, kind, category, number, err := browseQuery(r.URL.RawQuery)
	if err != nil {
		s.publicError(w, http.StatusBadRequest, "Check the search and filters.")
		return
	}
	rows, err := s.catalogue.Browse(r.Context(), query, kind, category, (number-1)*pageSize, pageSize+1)
	if err != nil {
		s.publicError(w, http.StatusServiceUnavailable, "The catalogue is temporarily unavailable.")
		return
	}
	categories, err := s.catalogue.Categories(r.Context())
	if err != nil {
		s.publicError(w, http.StatusServiceUnavailable, "The catalogue is temporarily unavailable.")
		return
	}
	data := cataloguePage{Query: query, Kind: kind, Category: category, Results: rows, Categories: categories}
	if number > 1 {
		data.Previous = browseURL(query, kind, category, number-1)
	}
	if len(rows) > pageSize {
		data.Results = rows[:pageSize]
		data.Next = browseURL(query, kind, category, number+1)
	}
	render(w, http.StatusOK, "browse", page{Title: "Store", Console: s.workflow != nil, Data: data})
}

func browseQuery(raw string) (query, kind, category string, number int, err error) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", "", "", 0, err
	}
	for _, name := range []string{"q", "kind", "cat", "page"} {
		if len(values[name]) > 1 {
			return "", "", "", 0, errors.New("duplicate query parameter")
		}
	}
	query = strings.TrimSpace(values.Get("q"))
	kind, category = values.Get("kind"), values.Get("cat")
	if !utf8.ValidString(query) || strings.ContainsRune(query, 0) || len(query) > 512 ||
		(kind != "" && kind != "app" && kind != "game") || (category != "" && !validSlug(category)) {
		return "", "", "", 0, errors.New("invalid query or filter")
	}
	number = 1
	if input := values.Get("page"); input != "" {
		number, err = strconv.Atoi(input)
		if err != nil || number < 1 || number > 10000 {
			return "", "", "", 0, errors.New("invalid page")
		}
	}
	return query, kind, category, number, nil
}

func validSlug(value string) bool {
	if len(value) < 1 || len(value) > 64 || value[0] == '-' || value[len(value)-1] == '-' || strings.Contains(value, "--") {
		return false
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z' || char >= '0' && char <= '9' || char == '-') {
			return false
		}
	}
	return true
}

func browseURL(query, kind, category string, number int) string {
	values := url.Values{}
	for _, filter := range []struct{ key, value string }{{"q", query}, {"kind", kind}, {"cat", category}} {
		if filter.value != "" {
			values.Set(filter.key, filter.value)
		}
	}
	if number > 1 {
		values.Set("page", strconv.Itoa(number))
	}
	if encoded := values.Encode(); encoded != "" {
		return "/?" + encoded
	}
	return "/"
}

func (s *Site) appDetail(w http.ResponseWriter, r *http.Request) {
	slug := r.PathValue("slug")
	if !validSlug(slug) {
		s.publicError(w, http.StatusNotFound, "This app is unavailable.")
		return
	}
	detail, err := s.catalogue.Detail(r.Context(), slug, "")
	switch {
	case errors.Is(err, catalog.ErrNotFound):
		s.publicError(w, http.StatusNotFound, "This app is unavailable.")
	case err != nil:
		s.publicError(w, http.StatusServiceUnavailable, "The Store is temporarily unavailable.")
	default:
		view := detailPage{App: detail, Text: primaryText(detail.Texts), Reports: s.desk != nil}
		for i := range detail.Releases {
			if view.Newest == nil || detail.Releases[i].Code > view.Newest.Code {
				view.Newest = &detail.Releases[i]
			}
		}
		if view.Newest != nil && strings.HasPrefix(view.Newest.Source, "https://") {
			view.Source = view.Newest.Source
		}
		render(w, http.StatusOK, "detail", page{Title: detail.Name, Console: s.workflow != nil, Data: view})
	}
}

func (s *Site) publicError(w http.ResponseWriter, status int, message string) {
	render(w, status, "error", page{Title: http.StatusText(status), Console: s.workflow != nil, Error: message})
}

func primaryText(texts map[string]catalog.Text) catalog.Text {
	locales := make([]string, 0, len(texts))
	for locale := range texts {
		locales = append(locales, locale)
	}
	sort.Strings(locales)
	for _, locale := range locales {
		if strings.EqualFold(locale, "en") {
			return texts[locale]
		}
	}
	if len(locales) == 0 {
		return catalog.Text{}
	}
	return texts[locales[0]]
}
