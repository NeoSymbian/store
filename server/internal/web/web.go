// SPDX-License-Identifier: Apache-2.0

// Package web renders the public catalogue and the Store publishing console.
package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"html/template"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/npk"
	"github.com/NeoSymbian/store/server/internal/reports"
)

//go:embed templates/*.html static/*
var files embed.FS

// assetVersions maps each static file to a short content hash. Pages link "name?v=hash", so a deploy that changes a
// file changes its URL and no browser or edge cache serves the old copy.
var assetVersions = func() map[string]string {
	entries, err := files.ReadDir("static")
	if err != nil {
		panic(err)
	}
	versions := make(map[string]string, len(entries))
	for _, entry := range entries {
		content, err := files.ReadFile("static/" + entry.Name())
		if err != nil {
			panic(err)
		}
		sum := sha256.Sum256(content)
		versions[entry.Name()] = hex.EncodeToString(sum[:5])
	}
	return versions
}()

// AssetURL is the versioned URL of a static file.
func AssetURL(name string) string {
	version, ok := assetVersions[name]
	if !ok {
		panic("unknown Store asset " + name)
	}
	return "/store-assets/" + name + "?v=" + version
}

var views = template.Must(template.New("store").Funcs(template.FuncMap{
	"asset":        AssetURL,
	"size":         formatSize,
	"screenNumber": func(index int) int { return index + 1 },
	"ago":          ago,
	"version":      func(v [3]uint32) string { return fmt.Sprintf("%d.%d.%d", v[0], v[1], v[2]) },
	"has":          slices.Contains[[]string],
	"langs":        langs,
	"sisLangs":     sisLangs,
	"rating":       func(r *float64) string { return strconv.FormatFloat(*r, 'f', 1, 64) },
	"initial":      initial,
	"upper":        strings.ToUpper,
	"gradeName":    gradeName,
	"short": func(sha string) string {
		if len(sha) < 8 {
			return sha
		}
		return sha[:4] + "…" + sha[len(sha)-4:]
	},
	"reportRow": func(r catalog.Report, csrf, ret string) reportRow {
		return reportRow{Report: r, CSRF: csrf, Return: ret}
	},
}).ParseFS(files, "templates/*.html"))

// reportRow carries one reported review and its form's context into the shared "report-row" template.
type reportRow struct {
	Report       catalog.Report
	CSRF, Return string
}

// initial is the letter shown on an app tile without an icon.
func initial(name string) string {
	for _, r := range name {
		return strings.ToUpper(string(r))
	}
	return "?"
}

// ago gives a coarse age like the boards' "2 h" or "1 d".
func ago(t time.Time) string {
	age := time.Since(t)
	switch {
	case age < time.Hour:
		return strconv.Itoa(max(1, int(age.Minutes()))) + " min"
	case age < 48*time.Hour:
		return strconv.Itoa(int(age.Hours())) + " h"
	default:
		return strconv.Itoa(int(age.Hours()/24)) + " d"
	}
}

// langs lists the language codes of an .npk's [text] tables, sorted.
func langs(texts map[string]npk.Text) string {
	codes := slices.Sorted(maps.Keys(texts))
	return strings.Join(codes, ", ")
}

// sisLanguages names the common Symbian TLanguage codes as the .npk pages do (BCP 47); others show as numbers.
var sisLanguages = map[uint32]string{1: "en", 2: "fr", 3: "de", 4: "es", 5: "it", 6: "sv", 7: "da", 8: "no", 9: "fi",
	10: "en-US", 13: "pt", 14: "tr", 16: "ru", 17: "hu", 18: "nl", 25: "cs", 27: "pl", 31: "zh-CN", 32: "ja", 37: "ar",
	54: "el", 93: "uk"}

func sisLangs(codes []uint32) string {
	names := make([]string, len(codes))
	for i, code := range codes {
		if names[i] = sisLanguages[code]; names[i] == "" {
			names[i] = "lang " + strconv.FormatUint(uint64(code), 10)
		}
	}
	return strings.Join(names, ", ")
}

type Site struct {
	catalogue Catalogue
	workflow  Workflow
	ownerID   int64
	classic   Classic
	// NS23 app reports; nil = off.
	desk       *reports.Desk
	reportList ReportList
	// ST18 publishing; nil = off.
	publishing Publishing
	githubAPI  string
}

func New(catalogue Catalogue, workflow Workflow) *Site {
	return &Site{catalogue: catalogue, workflow: workflow}
}

type page struct {
	Title   string
	Console bool
	Nav     string
	CSRF    string
	Login   string
	Admin   bool
	Owner   bool
	Error   string
	Data    any
}

func render(w http.ResponseWriter, status int, view string, value page) {
	var buffer bytes.Buffer
	if err := views.ExecuteTemplate(&buffer, view, value); err != nil {
		slog.Error("render Store page", "view", view, "error", err)
		http.Error(w, "The Store could not load this page.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'self'; font-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "strict-origin")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buffer.Bytes())
}

func asset(name, contentType string) http.HandlerFunc {
	content, err := files.ReadFile("static/" + name)
	if err != nil {
		panic(err)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if strings.HasSuffix(name, ".ttf") {
			w.Header().Set("Cache-Control", "public, max-age=2592000, immutable")
		} else {
			w.Header().Set("Cache-Control", "public, max-age=3600")
		}
		_, _ = w.Write(content)
	}
}

func formatSize(size int64) string {
	const mib = 1 << 20
	if size >= mib {
		return strconv.FormatFloat(float64(size)/mib, 'f', 1, 64) + " MiB"
	}
	return strconv.FormatInt((size+1023)/1024, 10) + " KiB"
}

// gradeName is how a classic release's grade (NS24) reads on its page.
func gradeName(grade string) string {
	switch grade {
	case "A":
		return "Works well"
	case "B":
		return "Works with issues"
	case "C":
		return "Starts, unusable"
	case "D":
		return "Fails at start"
	}
	return "Not tested yet"
}
