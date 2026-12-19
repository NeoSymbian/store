// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/NeoSymbian/store/server/internal/api"
	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/ci"
	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/jackc/pgx/v5"
)

// checkTesters walks ST19 right after ci-notes got an approved third-party Dev release (code 101 over Stable 100):
// only phones holding one of the app's valid invite codes see it, on /v1/index, /v1/apps/{id} and /v1/updates.
func checkTesters(t *testing.T, ctx context.Context, repo *db.DB, sql *pgx.Conn, client *http.Client, base string,
	key ed25519.PublicKey, developer int64, notesUID uint32, notes string) {
	t.Helper()
	tests := func(codes string) http.Header {
		if codes == "" {
			return nil
		}
		return http.Header{api.TestsHeader: {codes}}
	}
	indexCode := func(query, codes string) uint64 {
		t.Helper()
		header, body := request(t, client, base+"/v1/index"+query, tests(codes), http.StatusOK)
		signature, err := base64.StdEncoding.DecodeString(header.Get("X-Neo-Sig"))
		if err != nil || !ed25519.Verify(key, body, signature) {
			t.Fatalf("the index for %q does not verify", codes)
		}
		return *findSummary(t, body, "ci-notes").Code
	}
	newestRelease := func(query, codes string) catalog.Release {
		t.Helper()
		_, body := request(t, client, base+"/v1/apps/ci-notes"+query, tests(codes), http.StatusOK)
		return decode[catalog.Detail](t, body).Releases[0]
	}
	updates := func(channel, codes string) []catalog.Update {
		t.Helper()
		body := fmt.Sprintf(`{"channel":%q,"installed":[{"uid":%d,"code":100}]}`, channel, notesUID)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/v1/updates", strings.NewReader(body))
		check(t, err)
		req.Header.Set("Content-Type", "application/json")
		if codes != "" {
			req.Header.Set(api.TestsHeader, codes)
		}
		resp, err := client.Do(req)
		check(t, err)
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		check(t, err)
		var result []catalog.Update
		if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &result) != nil {
			t.Fatalf("POST /v1/updates = %d: %s", resp.StatusCode, raw)
		}
		return result
	}
	visible := func(codes string) bool {
		t.Helper()
		index, detail := indexCode("", codes), newestRelease("", codes)
		u := updates("stable", codes)
		switch {
		case index == 101 && detail.Code == 101 && len(u) == 1 && u[0].Code == 101:
			return true
		case index == 100 && detail.Code == 100 && len(u) == 0:
			return false
		}
		t.Fatalf("codes %q: index %d, detail %d, updates %+v", codes, index, detail.Code, u)
		return false
	}

	// Without a code a third-party Dev release stays hidden, even on channel=dev.
	if c := indexCode("?channel=dev", ""); c != 100 {
		t.Fatalf("the Dev index shows the third-party Dev code %d", c)
	}
	if r := newestRelease("?channel=dev", ""); r.Code != 100 {
		t.Fatalf("the Dev detail shows release %d", r.Code)
	}
	if u := updates("dev", ""); len(u) != 0 {
		t.Fatalf("Dev updates without a code %+v", u)
	}
	if visible("") {
		t.Fatal("visible without a code")
	}

	// The app's code shows it on any channel; another app's code, a malformed code and an unknown one don't.
	if _, err := repo.NewInviteCode(ctx, developer+1, "ci-notes", 0); err == nil {
		t.Fatal("an invite code for someone else's app")
	}
	notesCode, err := repo.NewInviteCode(ctx, developer, "ci-notes", 0)
	check(t, err)
	extraCode, err := repo.NewInviteCode(ctx, developer, "ci-extra", 30)
	check(t, err)
	if !regexp.MustCompile(`^[ABCDEFGHJKMNPQRSTUVWXYZ2-9]{8}$`).MatchString(notesCode.Code) || extraCode.ExpiresAt == nil {
		t.Fatalf("invite codes %+v %+v", notesCode, extraCode)
	}
	if visible(extraCode.Code) || visible("not-a-code, ZZZZZZZZ") {
		t.Fatal("another app's or an unknown code shows the Dev release")
	}
	if !visible(strings.ToLower(notesCode.Code)) || !visible(extraCode.Code+", "+notesCode.Code) {
		t.Fatal("the app's code doesn't show the Dev release")
	}
	if r := newestRelease("", notesCode.Code); r.Notes != notes || r.Channel != "dev" {
		t.Fatalf("the tester's Dev release %+v", r)
	}
	if c := indexCode("?channel=dev", notesCode.Code); c != 101 {
		t.Fatalf("the tester's Dev index has code %d", c)
	}
	request(t, client, base+"/v1/index", tests(strings.Repeat("ZZZZZZZZ,", 17)), http.StatusBadRequest)
	// Uses count the requests that carried the code: two visible() of three requests, a detail and an index.
	codes, err := repo.InviteCodes(ctx, "ci-notes")
	check(t, err)
	if len(codes) != 1 || codes[0].Uses != 8 {
		t.Fatalf("ci-notes codes %+v", codes)
	}

	// The UID block decides, not the owner: the same app in the system block holder's own 0xE1 block still needs a code.
	var system int64
	check(t, sql.QueryRow(ctx, `SELECT github_id FROM uid_ranges WHERE first_uid = 3758096384`).Scan(&system))
	move := func(to int64) {
		t.Helper()
		_, err := sql.Exec(ctx, `UPDATE uid_ranges SET github_id = $1 WHERE $2 BETWEEN first_uid AND last_uid`, to, int64(notesUID))
		check(t, err)
		_, err = sql.Exec(ctx, `UPDATE st2_app_owners SET github_id = $1 WHERE app_id = 'ci-notes'`, to)
		check(t, err)
	}
	move(system)
	if c := indexCode("?channel=dev", ""); c != 100 {
		t.Fatalf("the system developer's 0xE1 app shows Dev code %d without a code", c)
	}
	if r := newestRelease("?channel=dev", ""); r.Code != 100 {
		t.Fatalf("the system developer's 0xE1 app's detail shows release %d without a code", r.Code)
	}
	if c := indexCode("?channel=dev", notesCode.Code); c != 101 {
		t.Fatalf("the system developer's 0xE1 app has code %d with its code", c)
	}
	move(developer)

	// An expired code and a revoked one drop it.
	_, err = sql.Exec(ctx, `UPDATE invite_codes SET expires_at = now() - interval '1 second' WHERE id = $1`, notesCode.ID)
	check(t, err)
	if visible(notesCode.Code) {
		t.Fatal("an expired code shows the Dev release")
	}
	_, err = sql.Exec(ctx, `UPDATE invite_codes SET expires_at = NULL WHERE id = $1`, notesCode.ID)
	check(t, err)
	if err := repo.RevokeInviteCode(ctx, developer+1, notesCode.ID); err == nil {
		t.Fatal("someone else revoked the code")
	}
	check(t, repo.RevokeInviteCode(ctx, developer, notesCode.ID))
	if visible(notesCode.Code) {
		t.Fatal("a revoked code shows the Dev release")
	}
}

// checkPublishingConsole walks ST18's Publishing page as the developer of ci-notes: a repo link resolved through a
// (fake) GitHub API, its CI key, an API token shown once, and invite codes, every form CSRF-protected.
func checkPublishingConsole(t *testing.T, ctx context.Context, repo *db.DB, sql *pgx.Conn, devClient *http.Client,
	base, devCSRF string, developer int64) {
	t.Helper()
	page := func() string {
		t.Helper()
		_, body := request(t, devClient, base+"/console/apps/ci-notes/publishing", nil, http.StatusOK)
		return string(body)
	}
	const app = "/console/apps/ci-notes/publishing"
	if !strings.Contains(page(), "No repo is linked") {
		t.Fatal("the Publishing page lists a removed link")
	}
	request(t, devClient, base+"/console/apps/someone-else/publishing", nil, http.StatusNotFound)
	_, pick := request(t, devClient, base+"/console/publishing", nil, http.StatusOK)
	if !strings.Contains(string(pick), `href="`+app+`"`) {
		t.Fatal("the Publishing pick page lacks ci-notes")
	}

	// A form without the CSRF token is refused.
	workflowPost(t, devClient, base, app+"/testers", "application/x-www-form-urlencoded", "", strings.NewReader(""), http.StatusForbidden)

	// Repo links: the repository id comes from GitHub; an unknown repository is refused.
	link := url.Values{"repository": {"Octo/Notes2"}, "workflow": {".github/workflows/neostore.yml"},
		"dev_branch": {"main"}, "stable_env": {"neostore"}}
	postForm(t, devClient, base, app+"/links", devCSRF, link, http.StatusSeeOther)
	link.Set("repository", "octo/missing")
	postForm(t, devClient, base, app+"/links", devCSRF, link, http.StatusBadRequest)
	links, err := repo.RepoLinks(ctx, developer)
	check(t, err)
	if l := links[0]; l.RepositoryID != 4242 || l.Repository != "octo/notes2" || l.RemovedAt != nil || len(l.Apps) != 1 || l.Apps[0] != "ci-notes" {
		t.Fatalf("console link %+v", l)
	}
	linkPath := fmt.Sprintf("%s/links/%d", app, links[0].ID)
	if !strings.Contains(page(), "octo/notes2") {
		t.Fatal("the page doesn't list the link")
	}

	// CI keys: one active per link.
	ciKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x65}, 32)).Public().(ed25519.PublicKey)
	postForm(t, devClient, base, linkPath+"/keys", devCSRF, url.Values{"label": {"Actions"}, "pubkey": {hex.EncodeToString(ciKey)}}, http.StatusSeeOther)
	otherPub := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x66}, 32)).Public().(ed25519.PublicKey)
	postForm(t, devClient, base, linkPath+"/keys", devCSRF, url.Values{"label": {"Again"}, "pubkey": {hex.EncodeToString(otherPub)}}, http.StatusConflict)
	var keyID int64
	check(t, sql.QueryRow(ctx, `SELECT id FROM developer_keys WHERE link_id = $1 AND kind = 'ci' AND revoked_at IS NULL`, links[0].ID).Scan(&keyID))
	if !strings.Contains(page(), hex.EncodeToString(ciKey)) {
		t.Fatal("the page doesn't list the CI key")
	}
	postForm(t, devClient, base, fmt.Sprintf("%s/keys/%d/revoke", app, keyID), devCSRF, nil, http.StatusSeeOther)
	postForm(t, devClient, base, linkPath+"/keys", devCSRF, url.Values{"label": {"Again"}, "pubkey": {hex.EncodeToString(otherPub)}}, http.StatusSeeOther)

	// API tokens: shown once, kept as a hash.
	shown := postFormBody(t, devClient, base, app+"/tokens", devCSRF,
		url.Values{"label": {"Other CI"}, "days": {"30"}, "channel": {"dev", "stable"}}, http.StatusOK)
	token := regexp.MustCompile(`nst_[a-z2-7]+`).FindString(shown)
	if token == "" || strings.Contains(page(), token) {
		t.Fatalf("the token isn't shown once: %q", token)
	}
	var stored []byte
	var label string
	var channels []string
	check(t, sql.QueryRow(ctx, `SELECT sha256, label, channels FROM api_tokens WHERE github_id = $1 ORDER BY id DESC LIMIT 1`,
		developer).Scan(&stored, &label, &channels))
	if !bytes.Equal(stored, ci.HashToken(token)) || label != "Other CI" || len(channels) != 2 {
		t.Fatalf("stored token %x %q %v", stored, label, channels)
	}
	postFormBody(t, devClient, base, app+"/tokens", devCSRF, url.Values{"days": {"400"}, "channel": {"dev"}}, http.StatusBadRequest)
	tokens, err := repo.Tokens(ctx, developer)
	check(t, err)
	postForm(t, devClient, base, fmt.Sprintf("%s/tokens/%d/revoke", app, tokens[0].ID), devCSRF, nil, http.StatusSeeOther)
	if tokens, _ = repo.Tokens(ctx, developer); tokens[0].RevokedAt == nil {
		t.Fatal("the token isn't revoked")
	}

	// Invite codes: made, listed with their link, revoked.
	postForm(t, devClient, base, app+"/testers", devCSRF, url.Values{"days": {"7"}}, http.StatusSeeOther)
	codes, err := repo.InviteCodes(ctx, "ci-notes")
	check(t, err)
	if codes[0].ExpiresAt == nil || codes[0].RevokedAt != nil || !strings.Contains(page(), "neostore://test/"+codes[0].Code) {
		t.Fatalf("console invite code %+v", codes[0])
	}
	postForm(t, devClient, base, fmt.Sprintf("%s/testers/%d/revoke", app, codes[0].ID), devCSRF, nil, http.StatusSeeOther)
	if codes, _ = repo.InviteCodes(ctx, "ci-notes"); codes[0].RevokedAt == nil {
		t.Fatal("the invite code isn't revoked")
	}

	// Removing the link from the console; audit rows record every change.
	postForm(t, devClient, base, linkPath+"/remove", devCSRF, nil, http.StatusSeeOther)
	var audited int
	check(t, sql.QueryRow(ctx, `SELECT count(DISTINCT action) FROM st2_audit WHERE actor_id = $1 AND action IN
		('ci_link_add', 'ci_link_remove', 'add_key', 'revoke_key', 'token_new', 'token_revoke', 'invite_new', 'invite_revoke')`,
		developer).Scan(&audited))
	if audited != 8 {
		t.Fatalf("%d of 8 audit actions", audited)
	}
}

// fakeGitHub answers GET /repos/{owner}/{repo} for octo/notes2 only, as GitHub's REST API does.
func fakeGitHub(t *testing.T) string {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.URL.Path, "/repos/octo/notes2") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id": 4242, "full_name": "octo/notes2"}`)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// postFormBody posts a CSRF form and returns the response body.
func postFormBody(t *testing.T, client *http.Client, origin, path, csrf string, form url.Values, status int) string {
	t.Helper()
	form.Set("csrf", csrf)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+path, strings.NewReader(form.Encode()))
	check(t, err)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	check(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	check(t, err)
	if resp.StatusCode != status {
		t.Fatalf("POST %s = %d, want %d: %s", path, resp.StatusCode, status, body)
	}
	return string(body)
}
