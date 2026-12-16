// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const testOrigin = "https://store.test"

type testFlow struct{ binding, verifier string }

type memoryStore struct {
	flows     map[string]testFlow
	sessions  map[string]Account
	suspended map[int64]bool
}

func newMemoryStore() *memoryStore {
	return &memoryStore{flows: make(map[string]testFlow), sessions: make(map[string]Account)}
}

func (m *memoryStore) SaveFlow(_ context.Context, state, binding []byte, verifier string, _ time.Time) error {
	m.flows[string(state)] = testFlow{binding: string(binding), verifier: verifier}
	return nil
}

func (m *memoryStore) ConsumeFlow(_ context.Context, state, binding []byte) (string, error) {
	flow, found := m.flows[string(state)]
	if !found || flow.binding != string(binding) {
		return "", ErrMissing
	}
	delete(m.flows, string(state))
	return flow.verifier, nil
}

func (m *memoryStore) SaveSession(_ context.Context, account Account, token, previous []byte, _ time.Time) error {
	if m.suspended[account.ID] {
		return ErrSuspended
	}
	delete(m.sessions, string(previous))
	m.sessions[string(token)] = account
	return nil
}

func (m *memoryStore) Session(_ context.Context, token []byte) (Account, error) {
	account, found := m.sessions[string(token)]
	if !found {
		return Account{}, ErrMissing
	}
	return account, nil
}

func (m *memoryStore) DeleteSession(_ context.Context, token []byte) error {
	delete(m.sessions, string(token))
	return nil
}

func (m *memoryStore) PruneAuth(context.Context) error { return nil }

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func response(body string) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestGitHubFlowSessionAndRoles(t *testing.T) {
	const providerOrigin = "https://provider.test"
	var challenge, csrf string
	var exchanges int
	storage := newMemoryStore()
	service, err := New(Config{
		Origin: testOrigin, OwnerID: 1, ClientID: "test-client", ClientSecret: "test-secret",
		Provider: &Provider{
			AuthorizationURL: providerOrigin + "/authorize", TokenURL: providerOrigin + "/token", UserURL: providerOrigin + "/user",
			Client: &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				switch r.URL.Path {
				case "/token":
					exchanges++
					if err := r.ParseForm(); err != nil || r.Method != http.MethodPost || r.Form.Get("client_id") != "test-client" ||
						r.Form.Get("client_secret") != "test-secret" || r.Form.Get("redirect_uri") != testOrigin+CallbackPath ||
						base64.RawURLEncoding.EncodeToString(digest(r.Form.Get("code_verifier"))) != challenge {
						t.Fatal("unexpected exchange request or failed PKCE verification")
					}
					return response(fmt.Sprintf(`{"access_token":%q,"token_type":"bearer"}`, r.Form.Get("code")))
				case "/user":
					// The same login intentionally belongs to different immutable IDs.
					if r.Header.Get("Authorization") == "Bearer owner" {
						return response(`{"id":1,"login":"store-owner"}`)
					}
					if r.Header.Get("Authorization") == "Bearer developer" {
						return response(`{"id":2,"login":"store-owner"}`)
					}
					t.Fatal("missing or unexpected provider token")
				}
				return nil, fmt.Errorf("unexpected route %s", r.URL.Path)
			})},
		},
	}, storage)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	service.Register(mux)
	mux.Handle("GET /console/identity", service.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity := Current(r)
		csrf = identity.CSRF
		fmt.Fprint(w, identity.ID)
	})))
	mux.Handle("GET /console/admin", service.Admin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	mux.Handle("GET /console/owner", service.Owner(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	mux.Handle("POST /console/upload", service.Require(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})))
	handler := service.Guard(mux)
	start := func() (*http.Cookie, string) {
		t.Helper()
		signIn := perform(handler, request(http.MethodGet, SignInPath, nil))
		if signIn.Header().Get("Referrer-Policy") != "strict-origin" {
			t.Fatal("sign-in page must allow a browser form to send Origin")
		}
		prelude := responseCookie(t, signIn, signInCookie)
		form := url.Values{"csrf": {prelude.Value}}
		r := request(http.MethodPost, StartPath, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(prelude)
		started := perform(handler, r)
		if started.Code != http.StatusSeeOther {
			t.Fatalf("start: %d %s", started.Code, started.Body.String())
		}
		location, err := url.Parse(started.Header().Get("Location"))
		if err != nil || location.Host != "provider.test" || location.Query().Get("code_challenge_method") != "S256" ||
			location.Query().Get("redirect_uri") != testOrigin+CallbackPath || location.Query().Has("scope") {
			t.Fatalf("unexpected authorization redirect: %v", location)
		}
		challenge = location.Query().Get("code_challenge")
		state := location.Query().Get("state")
		if _, present := storage.flows[state]; present {
			t.Fatal("raw OAuth state persisted")
		}
		return responseCookie(t, started, flowCookie), state
	}
	callback := func(binding, session *http.Cookie, state, code string) *httptest.ResponseRecorder {
		r := request(http.MethodGet, CallbackPath+"?"+url.Values{"state": {state}, "code": {code}}.Encode(), nil)
		r.AddCookie(binding)
		if session != nil {
			r.AddCookie(session)
		}
		return perform(handler, r)
	}
	flow, state := start()
	wrong, _ := randomToken()
	if got := callback(&http.Cookie{Name: flowCookie, Value: wrong}, nil, state, "owner"); got.Code != http.StatusBadRequest || exchanges != 0 {
		t.Fatalf("wrong browser binding passed: %d", got.Code)
	}
	first := callback(flow, nil, state, "owner")
	if first.Code != http.StatusSeeOther || first.Header().Get("Location") != ConsolePath ||
		first.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("callback: %d %s", first.Code, first.Body.String())
	}
	owner := responseCookie(t, first, sessionCookie)
	if _, persisted := storage.sessions[owner.Value]; persisted || len(storage.sessions) != 1 {
		t.Fatal("session token storage is not opaque")
	}
	if got := callback(flow, nil, state, "owner"); got.Code != http.StatusBadRequest || exchanges != 1 {
		t.Fatalf("callback replay passed: %d", got.Code)
	}
	r := request(http.MethodGet, "/console/admin", nil)
	r.AddCookie(owner)
	if got := perform(handler, r); got.Code != http.StatusNoContent {
		t.Fatalf("owner access: %d", got.Code)
	}
	r = request(http.MethodGet, "/console/owner", nil)
	r.AddCookie(owner)
	if got := perform(handler, r); got.Code != http.StatusNoContent {
		t.Fatalf("owner-only access: %d", got.Code)
	}
	flow, state = start()
	developer := responseCookie(t, callback(flow, owner, state, "developer"), sessionCookie)
	if _, exists := storage.sessions[string(digest(owner.Value))]; exists {
		t.Fatal("old session survived identity rotation")
	}
	r = request(http.MethodGet, "/console/admin", nil)
	r.AddCookie(developer)
	if got := perform(handler, r); got.Code != http.StatusForbidden {
		t.Fatalf("developer impersonated owner by login name: %d", got.Code)
	}
	// A granted admin reaches admin pages but not the owner's; a revoke applies on the next request.
	stored := string(digest(developer.Value))
	if storage.sessions[stored].ID != 2 {
		t.Fatal("developer session not found")
	}
	for _, granted := range []bool{true, false} {
		account := storage.sessions[stored]
		account.Admin = granted
		storage.sessions[stored] = account
		for path, want := range map[string]int{"/console/admin": http.StatusForbidden, "/console/owner": http.StatusForbidden} {
			if granted && path == "/console/admin" {
				want = http.StatusNoContent
			}
			r = request(http.MethodGet, path, nil)
			r.AddCookie(developer)
			if got := perform(handler, r); got.Code != want {
				t.Fatalf("admin=%v %s: %d, want %d", granted, path, got.Code, want)
			}
		}
	}
	r = request(http.MethodGet, "/console/identity", nil)
	r.AddCookie(developer)
	if got := perform(handler, r); got.Code != http.StatusOK || got.Body.String() != "2" || !validToken(csrf) {
		t.Fatalf("developer identity: %d %s", got.Code, got.Body.String())
	}

	for _, tc := range []struct {
		name, origin, token string
		status              int
	}{
		{"missing token", testOrigin, "", http.StatusForbidden},
		{"foreign origin", "https://elsewhere.test", csrf, http.StatusForbidden},
		{"bad token", testOrigin, wrong, http.StatusForbidden},
		{"same-origin token", testOrigin, csrf, http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := request(http.MethodPost, "/console/upload", unreadableBody{t})
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Content-Type", "multipart/form-data; boundary=test")
			if tc.token != "" {
				r.Header.Set(CSRFHeader, tc.token)
			}
			r.AddCookie(developer)
			if got := perform(handler, r); got.Code != tc.status {
				t.Fatalf("upload authorization: got %d, want %d", got.Code, tc.status)
			}
		})
	}
	r = request(http.MethodPost, LogoutPath, strings.NewReader(url.Values{"csrf": {csrf}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(developer)
	if got := perform(handler, r); got.Code != http.StatusSeeOther || len(storage.sessions) != 0 {
		t.Fatalf("logout did not revoke the session: %d", got.Code)
	}
	// A suspended developer cannot sign in again.
	storage.suspended = map[int64]bool{2: true}
	flow, state = start()
	if got := callback(flow, nil, state, "developer"); got.Code != http.StatusForbidden || len(storage.sessions) != 0 ||
		!strings.Contains(got.Body.String(), "suspended") {
		t.Fatalf("suspended developer signed in: %d %s", got.Code, got.Body.String())
	}
}

func TestEdgeGuard(t *testing.T) {
	secret := strings.Repeat("s", 32)
	service, err := New(Config{Origin: testOrigin, OwnerID: 1, ClientID: "id", ClientSecret: "secret", EdgeSecret: secret}, newMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	handler := service.Guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, tc := range []struct {
		name, host, proto string
		signals           []string
		status            int
	}{
		{"direct TLS", "store.test", "", nil, http.StatusNotFound},
		{"forged protocol", "store.test", "https", nil, http.StatusNotFound},
		{"insecure visitor", "store.test", "http", []string{secret}, http.StatusNotFound},
		{"wrong host", "other.test", "https", []string{secret}, http.StatusNotFound},
		{"duplicate signal", "store.test", "https", []string{secret, secret}, http.StatusNotFound},
		{"trusted edge", "store.test", "https", []string{secret}, http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "https://"+tc.host+ConsolePath, nil)
			r.Header.Set("X-Forwarded-Proto", tc.proto)
			for _, signal := range tc.signals {
				r.Header.Add(EdgeHeader, signal)
			}
			got := perform(handler, r)
			if got.Code != tc.status || got.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("edge guard: got %d, want %d", got.Code, tc.status)
			}
		})
	}
}

func request(method, path string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, testOrigin+path, body)
	if method == http.MethodPost {
		r.Header.Set("Origin", testOrigin)
	}
	return r
}

func perform(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func responseCookie(t *testing.T, w *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == name {
			if !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode ||
				cookie.Path != "/" || cookie.Domain != "" || !validToken(cookie.Value) {
				t.Fatalf("invalid cookie attributes for %q", name)
			}
			return cookie
		}
	}
	t.Fatalf("missing %q cookie: %d %s", name, w.Code, w.Body.String())
	return nil
}

type unreadableBody struct{ t *testing.T }

func (body unreadableBody) Read([]byte) (int, error) {
	body.t.Fatal("middleware read the upload body")
	return 0, io.EOF
}
