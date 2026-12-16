// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Provider struct {
	AuthorizationURL string
	TokenURL         string
	UserURL          string
	Client           *http.Client
}

type github struct {
	Provider
	authorizationOrigin string
	clientID            string
	clientSecret        string
	callback            string
}

func newGitHub(config Config, callback string) (github, error) {
	provider := Provider{
		AuthorizationURL: "https://github.com/login/oauth/authorize",
		TokenURL:         "https://github.com/login/oauth/access_token",
		UserURL:          "https://api.github.com/user",
	}
	if config.Provider != nil {
		provider = *config.Provider
	}
	for _, endpoint := range []string{provider.AuthorizationURL, provider.TokenURL, provider.UserURL} {
		u, err := url.Parse(endpoint)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return github{}, errors.New("invalid GitHub endpoint")
		}
	}
	client := http.Client{}
	if provider.Client != nil {
		client = *provider.Client
	}
	// The provider's fixed endpoints need no redirects. Never forward an access
	// token, authorization code or application secret to another destination.
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	provider.Client = &client
	authorization, _ := url.Parse(provider.AuthorizationURL)
	return github{
		Provider: provider, authorizationOrigin: authorization.Scheme + "://" + authorization.Host,
		clientID: config.ClientID, clientSecret: config.ClientSecret, callback: callback,
	}, nil
}

// Stylesheet is the sign-in page's stylesheet URL; the server sets the versioned one from package web.
var Stylesheet = "/store-assets/store.css"

var signInPage = template.Must(template.New("sign-in").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="/store-assets/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="{{.Stylesheet}}"><title>Sign in · NeoStore</title></head>
<body><main class="signin"><section class="panel">
<span class="brand-tile" aria-hidden="true"><svg class="ic" viewBox="0 0 24 24"><g stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" fill="none" stroke="currentColor"><path d="M5 8.5h14l-1 11a1.5 1.5 0 0 1-1.5 1.4h-9A1.5 1.5 0 0 1 6 19.5z"/><path d="M9 10.5V7a3 3 0 0 1 6 0v3.5"/></g></svg></span>
<h1>NeoStore for developers</h1>
<p class="muted">Publish NeoSymbian apps and classic S60 packages you have the right to share. Every release is reviewed before it reaches phones.</p>
<form method="post" action="/console/auth/github/start">
<input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit" class="button"><svg class="ic" viewBox="0 0 24 24" aria-hidden="true"><path fill="currentColor" d="M12 2.5a9.5 9.5 0 0 0-3 18.5c.5.1.7-.2.7-.5v-1.7c-2.7.6-3.2-1.2-3.2-1.2-.4-1.1-1.1-1.4-1.1-1.4-.9-.6.1-.6.1-.6 1 .1 1.5 1 1.5 1 .9 1.5 2.3 1.1 2.9.8.1-.6.3-1.1.6-1.3-2.1-.2-4.4-1.1-4.4-4.8 0-1.1.4-1.9 1-2.6-.1-.2-.4-1.2.1-2.6 0 0 .8-.3 2.6 1a9 9 0 0 1 4.8 0c1.8-1.3 2.6-1 2.6-1 .5 1.4.2 2.4.1 2.6.6.7 1 1.5 1 2.6 0 3.7-2.3 4.6-4.4 4.8.3.3.7.9.7 1.8v2.7c0 .3.2.6.7.5A9.5 9.5 0 0 0 12 2.5z"/></svg>Sign in with GitHub</button>
</form>
<p class="hint">We read your public GitHub profile only. No passwords are stored.</p>
<p><a href="/">Back to the catalogue</a></p>
</section></main></body></html>`))

func (a *Auth) signIn(w http.ResponseWriter, r *http.Request) {
	csrf := cookieToken(r, signInCookie)
	if csrf == "" {
		var err error
		csrf, err = randomToken()
		if err != nil {
			http.Error(w, "Sign-in service unavailable", http.StatusServiceUnavailable)
			return
		}
		setCookie(w, signInCookie, csrf, flowLifetime)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = signInPage.Execute(w, struct{ CSRF, Stylesheet string }{csrf, Stylesheet})
}

func (a *Auth) start(w http.ResponseWriter, r *http.Request) {
	if !a.validForm(w, r, cookieToken(r, signInCookie)) {
		http.Error(w, "Invalid sign-in form", http.StatusForbidden)
		return
	}
	if err := a.Cleanup(r.Context()); err != nil {
		http.Error(w, "Sign-in service unavailable", http.StatusServiceUnavailable)
		return
	}
	state, stateErr := randomToken()
	binding, bindingErr := randomToken()
	verifier, verifierErr := randomToken()
	if errors.Join(stateErr, bindingErr, verifierErr) != nil {
		http.Error(w, "Sign-in service unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := a.store.SaveFlow(r.Context(), digest(state), digest(binding), verifier, time.Now().Add(flowLifetime)); err != nil {
		http.Error(w, "Could not start sign-in", http.StatusServiceUnavailable)
		return
	}
	clearCookie(w, signInCookie)
	setCookie(w, flowCookie, binding, flowLifetime)
	http.Redirect(w, r, a.github.authorizationURL(state, verifier), http.StatusSeeOther)
}

func (a *Auth) callback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	query, err := url.ParseQuery(r.URL.RawQuery)
	state := query.Get("state")
	binding := cookieToken(r, flowCookie)
	if err != nil || len(query["state"]) != 1 || !validToken(state) || binding == "" {
		http.Error(w, "Invalid GitHub sign-in. Start again.", http.StatusBadRequest)
		return
	}
	verifier, err := a.store.ConsumeFlow(r.Context(), digest(state), digest(binding))
	if errors.Is(err, ErrMissing) {
		http.Error(w, "Expired or invalid GitHub sign-in. Start again.", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "Sign-in service unavailable", http.StatusServiceUnavailable)
		return
	}
	clearCookie(w, flowCookie)
	code := query.Get("code")
	if len(query["code"]) != 1 || code == "" || len(code) > 1024 || query.Has("error") {
		http.Error(w, "GitHub sign-in was not completed. Start again.", http.StatusBadRequest)
		return
	}
	account, err := a.github.account(r.Context(), code, verifier)
	if err != nil {
		http.Error(w, "GitHub sign-in failed. Start again.", http.StatusBadGateway)
		return
	}
	session, err := randomToken()
	if err != nil {
		http.Error(w, "Sign-in service unavailable", http.StatusServiceUnavailable)
		return
	}
	var previous []byte
	if old := cookieToken(r, sessionCookie); old != "" {
		previous = digest(old)
	}
	err = a.store.SaveSession(r.Context(), account, digest(session), previous, time.Now().Add(sessionLifetime))
	if errors.Is(err, ErrSuspended) {
		http.Error(w, "Account suspended. Contact the store owner.", http.StatusForbidden)
		return
	}
	if err != nil {
		http.Error(w, "Could not save sign-in", http.StatusServiceUnavailable)
		return
	}
	setCookie(w, sessionCookie, session, sessionLifetime)
	http.Redirect(w, r, ConsolePath, http.StatusSeeOther)
}

func (g github) authorizationURL(state, verifier string) string {
	u, _ := url.Parse(g.AuthorizationURL)
	query := u.Query()
	query.Set("client_id", g.clientID)
	query.Set("redirect_uri", g.callback)
	query.Set("state", state)
	query.Set("code_challenge", base64.RawURLEncoding.EncodeToString(digest(verifier)))
	query.Set("code_challenge_method", "S256")
	u.RawQuery = query.Encode()
	return u.String()
}

func (g github) account(ctx context.Context, code, verifier string) (Account, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	form := url.Values{
		"client_id": {g.clientID}, "client_secret": {g.clientSecret}, "code": {code},
		"redirect_uri": {g.callback}, "code_verifier": {verifier},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, g.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return Account{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	var token struct {
		AccessToken string `json:"access_token"`
		Type        string `json:"token_type"`
	}
	if err := g.request(request, &token); err != nil {
		return Account{}, err
	}
	if token.AccessToken == "" || len(token.AccessToken) > 1024 || !strings.EqualFold(token.Type, "bearer") {
		return Account{}, errors.New("invalid GitHub token response")
	}
	request, err = http.NewRequestWithContext(ctx, http.MethodGet, g.UserURL, nil)
	if err != nil {
		return Account{}, err
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("Authorization", "Bearer "+token.AccessToken)
	request.Header.Set("User-Agent", "NeoSymbian-Store")
	var account Account
	if err := g.request(request, &account); err != nil {
		return Account{}, err
	}
	if account.ID <= 0 || strings.TrimSpace(account.Login) == "" || len(account.Login) > 128 {
		return Account{}, errors.New("invalid GitHub account response")
	}
	return account, nil
}

func (g github) request(request *http.Request, result any) error {
	response, err := g.Client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub returned status %d", response.StatusCode)
	}
	const maxResponseBytes = 64 << 10
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxResponseBytes {
		return errors.New("GitHub response is too large")
	}
	return json.Unmarshal(data, result)
}
