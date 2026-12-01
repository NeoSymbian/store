// SPDX-License-Identifier: Apache-2.0

// Package web renders the public catalogue and the Store publishing console.
package web

import (
	"bytes"
	"embed"
	"html/template"
	"log/slog"
	"net/http"
	"strconv"
)

//go:embed templates/*.html static/*
var files embed.FS

var views = template.Must(template.New("store").Funcs(template.FuncMap{
	"size":         formatSize,
	"screenNumber": func(index int) int { return index + 1 },
}).ParseFS(files, "templates/*.html"))

type Site struct {
	catalogue Catalogue
	workflow  Workflow
}

func New(catalogue Catalogue, workflow Workflow) *Site {
	return &Site{catalogue: catalogue, workflow: workflow}
}

type page struct {
	Title   string
	Console bool
	CSRF    string
	Login   string
	Admin   bool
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
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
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
		w.Header().Set("Cache-Control", "public, max-age=3600")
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
