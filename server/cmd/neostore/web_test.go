// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestPublicHTTPS(t *testing.T) {
	origin, err := url.Parse("https://store.neosymbian.org")
	if err != nil {
		t.Fatal(err)
	}
	handler := servePublicHTTPS(origin, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		name, target, proto string
		status              int
	}{
		{"plain HTTP", "http://store.neosymbian.org/?q=clock", "", 308},
		{"direct TLS", "https://store.neosymbian.org/?q=clock", "", 204},
		{"edge TLS", "http://store.neosymbian.org/?q=clock", "https", 204},
		{"other host", "https://other.example/?q=clock", "https", 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			req.Header.Set("X-Forwarded-Proto", tc.proto)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("got %d, want %d", rec.Code, tc.status)
			}
			if tc.status == 308 && rec.Header().Get("Location") != "https://store.neosymbian.org/?q=clock" {
				t.Fatalf("redirect lost catalogue URL: %q", rec.Header().Get("Location"))
			}
		})
	}
}

func TestRouteFeatureFlags(t *testing.T) {
	t.Setenv("STORE_WEB_ENABLED", "false")
	t.Setenv("STORE_CONSOLE_ENABLED", "false")
	handler, err := storeHandler(nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://store.neosymbian.org/console/", nil))
	if w.Code != 404 {
		t.Fatalf("disabled console returned %d", w.Code)
	}
	t.Setenv("STORE_CONSOLE_ENABLED", "true")
	t.Setenv("STORE_WEB_ORIGIN", "https://store.neosymbian.org")
	t.Setenv("STORE_WEB_EDGE_SECRET", "")
	t.Setenv("STORE_WEB_TLS_CERT", "")
	if _, err := storeHandler(nil, nil, nil); err == nil {
		t.Fatal("console was enabled with no trusted origin or certificate")
	}
}
