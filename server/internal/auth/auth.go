// SPDX-License-Identifier: Apache-2.0

// Package auth secures the browser console with GitHub identities and local sessions.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	ConsolePath     = "/console/"
	SignInPath      = "/console/sign-in"
	StartPath       = "/console/auth/github/start"
	CallbackPath    = "/console/auth/github/callback"
	LogoutPath      = "/console/logout"
	EdgeHeader      = "X-Neo-Store-Origin"
	CSRFHeader      = "X-CSRF-Token"
	sessionCookie   = "__Host-neostore-session"
	flowCookie      = "__Host-neostore-oauth"
	signInCookie    = "__Host-neostore-sign-in"
	tokenSize       = 32
	flowLifetime    = 10 * time.Minute
	sessionLifetime = 12 * time.Hour
	maxFormBytes    = 512 << 10
)

// ErrMissing is returned by stores for expired, missing or previously consumed credentials.
var ErrMissing = errors.New("credential not found")

// ErrSuspended is returned by SaveSession for an account an admin has suspended.
var ErrSuspended = errors.New("account suspended")

type Account struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	// Admin is a granted admin (console_admins); the owner is an admin regardless.
	Admin bool `json:"admin,omitempty"`
}

type Identity struct {
	ID    int64
	Login string
	Admin bool
	Owner bool
	CSRF  string
}

type Store interface {
	SaveFlow(ctx context.Context, state, binding []byte, verifier string, expires time.Time) error
	ConsumeFlow(ctx context.Context, state, binding []byte) (string, error)
	SaveSession(ctx context.Context, account Account, token, previous []byte, expires time.Time) error
	Session(ctx context.Context, token []byte) (Account, error)
	DeleteSession(ctx context.Context, token []byte) error
	PruneAuth(ctx context.Context) error
}

type Config struct {
	Origin       string
	ClientID     string
	ClientSecret string
	EdgeSecret   string
	OwnerID      int64
	// Provider overrides GitHub endpoints for in-process integration tests.
	Provider *Provider
}

type Auth struct {
	store      Store
	origin     string
	host       string
	edgeSecret string
	ownerID    int64
	github     github
}

func New(config Config, storage Store) (*Auth, error) {
	origin, err := url.Parse(config.Origin)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.User != nil ||
		origin.RawQuery != "" || origin.ForceQuery || origin.Fragment != "" || origin.Path != "" || origin.RawPath != "" {
		return nil, errors.New("console origin must be an HTTPS origin without a path")
	}
	if config.ClientID == "" || config.ClientSecret == "" || config.OwnerID <= 0 || storage == nil {
		return nil, errors.New("console requires a GitHub client ID, secret, owner ID and storage")
	}
	if config.EdgeSecret != "" && (len(config.EdgeSecret) < 32 || strings.TrimSpace(config.EdgeSecret) != config.EdgeSecret) {
		return nil, errors.New("console edge secret must contain at least 32 characters")
	}
	provider, err := newGitHub(config, origin.String()+CallbackPath)
	if err != nil {
		return nil, err
	}
	return &Auth{
		store: storage, origin: origin.String(), host: origin.Host, edgeSecret: config.EdgeSecret,
		ownerID: config.OwnerID, github: provider,
	}, nil
}

func (a *Auth) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+SignInPath, a.signIn)
	mux.HandleFunc("POST "+StartPath, a.start)
	mux.HandleFunc("GET "+CallbackPath, a.callback)
	mux.Handle("POST "+LogoutPath, a.Require(http.HandlerFunc(a.logout)))
}

// Guard must wrap the complete console subtree before any redirects or routes.
// When an edge secret is configured, a direct connection must never be trusted.
func (a *Auth) Guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// A no-referrer policy makes browsers send Origin: null for native form POSTs.
		w.Header().Set("Referrer-Policy", "strict-origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self' "+a.github.authorizationOrigin)
		secure := r.TLS != nil
		if a.edgeSecret != "" {
			secure = oneHeader(r, "X-Forwarded-Proto") == "https" &&
				constantEqual(oneHeader(r, EdgeHeader), a.edgeSecret)
		}
		if !secure || !strings.EqualFold(r.Host, a.host) {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

type level int

const (
	developer level = iota
	admin
	owner
)

func (a *Auth) Require(next http.Handler) http.Handler { return a.authorize(next, developer) }

func (a *Auth) Admin(next http.Handler) http.Handler { return a.authorize(next, admin) }

// OwnerID is the store owner's GitHub ID: always an admin, never suspendable.
func (a *Auth) OwnerID() int64 { return a.ownerID }

// Owner is for granting and revoking admin rights.
func (a *Auth) Owner(next http.Handler) http.Handler { return a.authorize(next, owner) }

type identityKey struct{}

func Current(r *http.Request) Identity {
	identity, _ := r.Context().Value(identityKey{}).(Identity)
	return identity
}

func (a *Auth) authorize(next http.Handler, need level) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session := cookieToken(r, sessionCookie)
		if session == "" {
			a.requireSignIn(w, r)
			return
		}
		account, err := a.store.Session(r.Context(), digest(session))
		if errors.Is(err, ErrMissing) {
			clearCookie(w, sessionCookie)
			a.requireSignIn(w, r)
			return
		}
		if err != nil {
			http.Error(w, "Sign-in service unavailable", http.StatusServiceUnavailable)
			return
		}
		isOwner := account.ID == a.ownerID
		if need == owner && !isOwner || need == admin && !isOwner && !account.Admin {
			http.Error(w, "Admin access required", http.StatusForbidden)
			return
		}
		identity := Identity{
			ID: account.ID, Login: account.Login, Admin: isOwner || account.Admin, Owner: isOwner,
			CSRF: base64.RawURLEncoding.EncodeToString(digest("csrf/v1:" + session)),
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !a.validForm(w, r, identity.CSRF) {
			http.Error(w, "Invalid form authorization", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, identity)))
	})
}

func (a *Auth) validForm(w http.ResponseWriter, r *http.Request, csrf string) bool {
	if csrf == "" || oneHeader(r, "Origin") != a.origin {
		return false
	}
	if values := r.Header.Values(CSRFHeader); len(values) != 0 {
		return len(values) == 1 && constantEqual(values[0], csrf)
	}
	kind, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || kind != "application/x-www-form-urlencoded" {
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	return r.ParseForm() == nil && len(r.PostForm["csrf"]) == 1 && constantEqual(r.PostForm.Get("csrf"), csrf)
}

func (a *Auth) requireSignIn(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		http.Redirect(w, r, SignInPath, http.StatusSeeOther)
		return
	}
	http.Error(w, "Sign in required", http.StatusUnauthorized)
}

func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	if err := a.store.DeleteSession(r.Context(), digest(cookieToken(r, sessionCookie))); err != nil {
		http.Error(w, "Could not sign out", http.StatusServiceUnavailable)
		return
	}
	clearCookie(w, sessionCookie)
	http.Redirect(w, r, SignInPath, http.StatusSeeOther)
}

// Cleanup deletes a bounded batch of expired login state and sessions.
func (a *Auth) Cleanup(ctx context.Context) error { return a.store.PruneAuth(ctx) }

func randomToken() (string, error) {
	raw := make([]byte, tokenSize)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func validToken(value string) bool {
	if len(value) != base64.RawURLEncoding.EncodedLen(tokenSize) {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == tokenSize
}

func digest(value string) []byte {
	hash := sha256.Sum256([]byte(value))
	return hash[:]
}

func constantEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func oneHeader(r *http.Request, name string) string {
	values := r.Header.Values(name)
	if len(values) == 1 {
		return values[0]
	}
	return ""
}

func cookieToken(r *http.Request, name string) string {
	cookies := r.CookiesNamed(name)
	if len(cookies) == 1 && validToken(cookies[0].Value) {
		return cookies[0].Value
	}
	return ""
}

func setCookie(w http.ResponseWriter, name, value string, lifetime time.Duration) {
	// The host prefix prevents a sibling subdomain from setting a console cookie.
	cookie := &http.Cookie{Name: name, Value: value, Path: "/",
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if lifetime > 0 {
		cookie.MaxAge = int(lifetime.Seconds())
		cookie.Expires = time.Now().Add(lifetime)
	} else {
		cookie.MaxAge = -1
		cookie.Expires = time.Unix(1, 0)
	}
	http.SetCookie(w, cookie)
}

func clearCookie(w http.ResponseWriter, name string) { setCookie(w, name, "", 0) }
