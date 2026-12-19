// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NeoSymbian/store/server/internal/api"
	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/NeoSymbian/store/server/internal/blob"
	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/ci"
	"github.com/NeoSymbian/store/server/internal/ci/citest"
	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/NeoSymbian/store/server/internal/npk/npktest"
	"github.com/NeoSymbian/store/server/internal/web"
	"github.com/jackc/pgx/v5"
)

// checkCIPublishing walks ST17 (NS19): a third-party developer links a repo to an app, and its CI uploads with GitHub
// OIDC or an API token. Every credential, link, ref, key and limit rule is tried.
func checkCIPublishing(t *testing.T, ctx context.Context, repo *db.DB, blobs *blob.Store, key ed25519.PrivateKey, databaseURL string) {
	t.Helper()
	const owner, developer int64 = 9200, 9201
	const audience = "https://store.example"
	sql, err := pgx.Connect(ctx, databaseURL)
	check(t, err)
	t.Cleanup(func() { _ = sql.Close(context.Background()) })
	issuer := citest.New(t)
	verifier := &ci.Verifier{Issuer: issuer.URL, JWKS: issuer.URL + "/jwks", Audience: audience, Client: http.DefaultClient}
	workflow := db.NewWorkflow(repo, blobs, key)
	site := web.New(repo, workflow)
	mux := http.NewServeMux()
	mux.Handle("/", api.New(repo, blobs, key, api.Options{}))
	mux.Handle("POST /v1/ci/releases", site.CIUpload(verifier, audience, time.Now))
	mux.Handle("POST /v1/dev/releases", site.MachineUpload(time.Now))
	site.RegisterPublic(mux)
	server := httptest.NewUnstartedServer(mux)
	login, err := auth.New(auth.Config{Origin: "https://" + server.Listener.Addr().String(),
		OwnerID: owner, ClientID: "fixture-client", ClientSecret: "fixture-secret"}, repo)
	check(t, err)
	console := http.NewServeMux()
	login.Register(console)
	site.RegisterConsole(console, login)
	mux.Handle("/console/", login.Guard(console))
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	ownerClient := workflowClient(t, ctx, repo, server, owner, "ci-owner")
	devClient := workflowClient(t, ctx, repo, server, developer, "ci-developer")
	ownerCSRF := workflowCSRF(t, ownerClient, server.URL)
	devCSRF := workflowCSRF(t, devClient, server.URL)

	// The developer's console key, UIDs and two apps, each with its first release from the console.
	devKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x61}, 32))
	postForm(t, devClient, server.URL, "/console/keys", devCSRF,
		url.Values{"label": {"laptop"}, "pubkey": {hex.EncodeToString(devKey.Public().(ed25519.PublicKey))}}, 303)
	postForm(t, devClient, server.URL, "/console/uids", devCSRF, nil, 303)
	ranges, err := repo.UIDRanges(ctx, developer)
	check(t, err)
	notesUID, extraUID := ranges[0].First, ranges[0].First+1
	const sysCap = 1 << 4 // ReadDeviceData
	build := func(uid uint32, appKey string, minor int, code uint64, signer ed25519.PrivateKey, caps uint64) []byte {
		exe := npktest.E32(uid, uid, 0, npktest.NetworkServices|caps, 600)
		m := npktest.Manifest(uid, appKey, fmt.Sprintf("1.%d.0", minor), code, "e32-aarch32", exe, "")
		if caps&sysCap != 0 {
			m = strings.Replace(m, `caps = ["NetworkServices"]`, `caps = ["NetworkServices", "ReadDeviceData"]`, 1)
		}
		return npktest.Build(m, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}}, signer)
	}
	for _, app := range []struct {
		slug, key string
		uid       uint32
	}{{"ci-notes", "cinotes", notesUID}, {"ci-extra", "ciextra", extraUID}} {
		draft := postForm(t, devClient, server.URL, "/console/drafts", devCSRF, url.Values{"slug": {app.slug}}, 303)
		postForm(t, devClient, server.URL, draft+"/listing", devCSRF, url.Values{
			"name": {"CI " + app.key}, "summary": {"Published from CI"}, "description": {"A CI test app"},
			"category": {"tools"}, "kind": {"app"}, "licence": {"Apache-2.0"},
		}, 303)
		fixtureIcon(t, devClient, server.URL, draft+"/media/icon", devCSRF)
		postPackage(t, devClient, server.URL, draft+"/release", devCSRF, app.key+".npk", build(app.uid, app.key, 0, 100, devKey, 0), 204)
		postForm(t, devClient, server.URL, draft+"/submit", devCSRF, nil, 303)
		postForm(t, ownerClient, server.URL, "/console/review/"+strings.TrimPrefix(draft, "/console/submissions/"), ownerCSRF,
			url.Values{"decision": {"approve"}, "note": {"First release"}}, 303)
	}

	// Two repo links, each with its CI key.
	const workflowFile = ".github/workflows/neostore.yml"
	notesLink, err := repo.AddRepoLink(ctx, db.RepoLink{GitHubID: developer, Repository: "octo/notes", RepositoryID: 1001,
		Workflow: workflowFile, DevBranch: "main", Stable: "neostore", Apps: []string{"ci-notes"}})
	check(t, err)
	extraLink, err := repo.AddRepoLink(ctx, db.RepoLink{GitHubID: developer, Repository: "octo/extra", RepositoryID: 1002,
		Workflow: workflowFile, DevBranch: "main", Stable: "neostore", Apps: []string{"ci-extra"}})
	check(t, err)
	if _, err := repo.AddRepoLink(ctx, db.RepoLink{GitHubID: developer, Repository: "octo/notes", RepositoryID: 1001,
		Workflow: workflowFile, DevBranch: "main", Stable: "neostore", Apps: []string{"ci-notes"}}); err == nil {
		t.Fatal("a second link of the same repo and app")
	}
	if _, err := repo.AddRepoLink(ctx, db.RepoLink{GitHubID: owner, Repository: "octo/notes", RepositoryID: 1003,
		Workflow: workflowFile, DevBranch: "main", Stable: "neostore", Apps: []string{"ci-notes"}}); err == nil {
		t.Fatal("a link to another developer's app")
	}
	notesKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x62}, 32))
	extraKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x63}, 32))
	check(t, repo.AddCIKey(ctx, notesLink, notesKey.Public().(ed25519.PublicKey), "notes CI"))
	check(t, repo.AddCIKey(ctx, extraLink, extraKey.Public().(ed25519.PublicKey), "extra CI"))

	jti := 0
	claims := func(change func(map[string]any)) map[string]any {
		jti++
		now := time.Now()
		c := map[string]any{"iss": issuer.URL, "aud": audience, "repository": "octo/notes", "repository_id": "1001",
			"job_workflow_ref": "octo/notes/" + workflowFile + "@refs/heads/main", "ref": "refs/heads/main",
			"event_name": "push", "sha": strings.Repeat("ab", 20), "jti": fmt.Sprintf("jti-%d", jti),
			"exp": now.Add(5 * time.Minute).Unix(), "nbf": now.Unix(), "iat": now.Unix()}
		if change != nil {
			change(c)
		}
		return c
	}
	oidc := func(change func(map[string]any)) string { return issuer.Sign(claims(change), nil) }
	upload := func(pkg []byte, channel, bearer string, header http.Header, status int) db.CIResult {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/ci/releases?channel="+channel, bytes.NewReader(pkg))
		check(t, err)
		for k, v := range header {
			req.Header[k] = v
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := client.Do(req)
		check(t, err)
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		if resp.StatusCode != status {
			t.Fatalf("CI upload = %d, want %d: %s", resp.StatusCode, status, buf.Bytes())
		}
		var result db.CIResult
		if status == http.StatusCreated {
			check(t, json.Unmarshal(buf.Bytes(), &result))
		}
		return result
	}
	code := uint64(100)
	minor := 0
	next := func(uid uint32, appKey string, signer ed25519.PrivateKey, caps uint64) []byte {
		code++
		minor++
		return build(uid, appKey, minor, code, signer, caps)
	}
	submissionStatus := func(id int64) string {
		var status string
		check(t, sql.QueryRow(ctx, `SELECT status FROM st2_submissions WHERE id = $1`, id).Scan(&status))
		return status
	}

	// Credentials and links.
	pkg := next(notesUID, "cinotes", notesKey, 0)
	upload(pkg, "dev", "", nil, 401)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	check(t, err)
	upload(pkg, "dev", issuer.Sign(claims(nil), other), nil, 401) // bad signature
	upload(pkg, "dev", oidc(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }), nil, 401)
	upload(pkg, "dev", oidc(func(c map[string]any) { c["repository_id"] = "9999" }), nil, 403)
	upload(pkg, "dev", oidc(func(c map[string]any) {
		c["job_workflow_ref"] = "octo/notes/.github/workflows/other.yml@refs/heads/main"
	}), nil, 403)
	upload(pkg, "dev", oidc(func(c map[string]any) {
		c["ref"], c["job_workflow_ref"] = "refs/heads/feature", "octo/notes/"+workflowFile+"@refs/heads/feature"
	}), nil, 403)
	upload(pkg, "dev", oidc(func(c map[string]any) { c["event_name"] = "pull_request" }), nil, 403)
	tag := func(c map[string]any) {
		c["ref"], c["job_workflow_ref"] = "refs/tags/v1.1.0", "octo/notes/"+workflowFile+"@refs/tags/v1.1.0"
		c["environment"] = "neostore"
	}
	upload(pkg, "stable", oidc(func(c map[string]any) { tag(c); delete(c, "environment") }), nil, 403)
	upload(next(notesUID, "cinotes", extraKey, 0), "dev", oidc(nil), nil, 403)   // the CI key of another link
	upload(next(0xE0005001, "cinotes", notesKey, 0), "dev", oidc(nil), nil, 403) // the system block
	upload(pkg, "dev", oidc(nil), http.Header{web.SourceHeader: {"https://github.com/a/b/tree/" + strings.Repeat("0", 40)}}, 400)
	upload(pkg, "dev", oidc(nil), http.Header{web.NotesHeader: {"not base64!"}}, 400)

	// Third-party Dev with user capabilities only: approved at once, with its notes and the source from the claims.
	notes := "Fixes the sync.\nAdds dark mode."
	reused := oidc(nil)
	got := upload(pkg, "dev", reused, http.Header{web.NotesHeader: {base64.StdEncoding.EncodeToString([]byte(notes))}}, 201)
	if got.State != "approved" || got.App != "ci-notes" || got.Channel != "dev" || got.Code != 101 || got.Version != "1.1.0" ||
		got.URL != audience+"/apps/ci-notes" || got.Release == 0 {
		t.Fatalf("OIDC Dev upload %+v", got)
	}
	upload(next(notesUID, "cinotes", notesKey, 0), "dev", reused, nil, 401) // the jti again
	if c := *findSummary(t, get(t, client, server.URL+"/v1/index?channel=dev"), "ci-notes").Code; c != 101 {
		t.Fatalf("the Dev index has code %d", c)
	}
	if c := *findSummary(t, get(t, client, server.URL+"/v1/index"), "ci-notes").Code; c != 100 {
		t.Fatalf("the Stable index has code %d", c)
	}
	releases := decode[catalog.Detail](t, get(t, client, server.URL+"/v1/apps/ci-notes?channel=dev")).Releases
	if releases[0].Code != 101 || releases[0].Notes != notes {
		t.Fatalf("Dev release %+v", releases[0])
	}
	var provenance string
	var verified bool
	check(t, sql.QueryRow(ctx, `SELECT provenance, source_verified FROM releases WHERE app_id = 'ci-notes' AND code = 101`).
		Scan(&provenance, &verified))
	if provenance != "https://github.com/octo/notes/tree/"+strings.Repeat("ab", 20) || !verified {
		t.Fatalf("OIDC release source %q verified=%v", provenance, verified)
	}
	upload(build(notesUID, "cinotes", 50, 101, notesKey, 0), "dev", oidc(nil), nil, 409) // the code isn't higher

	// A system capability waits for review even on Dev. The next Dev build supersedes it, a re-run of an older job
	// doesn't; an open build of one channel blocks the other until it is decided; Stable always waits.
	firstPkg := next(notesUID, "cinotes", notesKey, sysCap)
	first := upload(firstPkg, "dev", oidc(nil), nil, 201)
	if first.State != "review" {
		t.Fatalf("Dev with a system capability %+v", first)
	}
	second := upload(next(notesUID, "cinotes", notesKey, sysCap), "dev", oidc(nil), nil, 201)
	if second.State != "review" || submissionStatus(first.Release) != "discarded" {
		t.Fatalf("second Dev upload %+v; the first is %s", second, submissionStatus(first.Release))
	}
	upload(firstPkg, "dev", oidc(nil), nil, 409)                                  // an older job, re-run
	upload(next(notesUID, "cinotes", notesKey, 0), "stable", oidc(tag), nil, 409) // the Dev build waits
	if submissionStatus(second.Release) != "pending" {
		t.Fatalf("the waiting Dev build is %s", submissionStatus(second.Release))
	}
	check(t, workflow.Decide(ctx, owner, "ci-owner", second.Release, "reject", "Not this one", nil))
	stable := upload(next(notesUID, "cinotes", notesKey, 0), "stable", oidc(tag), nil, 201)
	if stable.State != "review" {
		t.Fatalf("Stable upload %+v", stable)
	}
	upload(next(notesUID, "cinotes", notesKey, 0), "dev", oidc(nil), nil, 409) // the Stable build waits
	if submissionStatus(stable.Release) != "pending" {
		t.Fatalf("the waiting Stable build is %s", submissionStatus(stable.Release))
	}
	upload(next(notesUID, "cinotes", notesKey, 0), "stable", oidc(func(c map[string]any) {
		tag(c)
		c["event_name"] = "workflow_dispatch"
	}), nil, 403)
	check(t, workflow.Decide(ctx, owner, "ci-owner", stable.Release, "reject", "Not yet", nil))

	// CI keys sign only CI uploads: not `neo publish` uploads, not console releases; a link has one.
	if err := repo.AddCIKey(ctx, notesLink, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x64}, 32)).Public().(ed25519.PublicKey), "second"); err == nil {
		t.Fatal("a second CI key for one link")
	}
	machine := next(notesUID, "cinotes", notesKey, 0)
	ts := time.Now().Unix()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/dev/releases?channel=dev", bytes.NewReader(machine))
	check(t, err)
	req.Header.Set(web.UploadHeader, strconv.FormatInt(ts, 10)+"."+hex.EncodeToString(ed25519.Sign(notesKey, db.UploadMessage(sha256.Sum256(machine), "dev", ts))))
	resp, err := client.Do(req)
	check(t, err)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("a CI key on /v1/dev/releases = %d, want 400", resp.StatusCode)
	}
	// A console draft still blocks.
	draft, err := workflow.CreateDraft(ctx, developer, "ci-developer", "ci-extra")
	check(t, err)
	extraClaims := func(c map[string]any) {
		c["repository"], c["repository_id"], c["job_workflow_ref"] = "octo/extra", "1002", "octo/extra/"+workflowFile+"@refs/heads/main"
	}
	upload(next(extraUID, "ciextra", extraKey, 0), "dev", oidc(extraClaims), nil, 409)
	postPackage(t, devClient, server.URL, fmt.Sprintf("/console/submissions/%d/release", draft), devCSRF, "extra.npk",
		next(extraUID, "ciextra", extraKey, 0), 400)
	check(t, workflow.Discard(ctx, developer, draft))
	if got := upload(next(extraUID, "ciextra", extraKey, 0), "dev", oidc(extraClaims), nil, 201); got.State != "approved" {
		t.Fatalf("extra upload %+v", got)
	}

	// API tokens: scoped to apps and channels, may name an unverified source, expire and are revoked.
	if _, _, err := repo.NewToken(ctx, developer, []string{"ci-notes"}, []string{"dev"}, 366); err == nil {
		t.Fatal("a token for more than a year")
	}
	tokenID, token, err := repo.NewToken(ctx, developer, []string{"ci-notes"}, []string{"dev"}, 90)
	check(t, err)
	source := "https://github.com/octo/notes/tree/" + strings.Repeat("cd", 20)
	upload(next(notesUID, "cinotes", notesKey, 0), "dev", ci.TokenPrefix+"unknown", nil, 401)
	upload(next(extraUID, "ciextra", extraKey, 0), "dev", token, nil, 403)    // outside its apps
	upload(next(notesUID, "cinotes", notesKey, 0), "stable", token, nil, 403) // outside its channels
	upload(next(notesUID, "cinotes", extraKey, 0), "dev", token, nil, 403)    // the CI key of a link not covering the app
	upload(next(notesUID, "cinotes", notesKey, 0), "dev", token, http.Header{web.SourceHeader: {"https://example.com/x"}}, 400)
	got = upload(next(notesUID, "cinotes", devKey, 0), "dev", token, http.Header{web.SourceHeader: {source}}, 201)
	check(t, sql.QueryRow(ctx, `SELECT provenance, source_verified FROM releases WHERE app_id = 'ci-notes' AND code = $1`,
		int64(got.Code)).Scan(&provenance, &verified))
	if got.State != "approved" || provenance != source || verified {
		t.Fatalf("token upload %+v: source %q verified=%v", got, provenance, verified)
	}
	var used bool
	check(t, sql.QueryRow(ctx, `SELECT last_used_at IS NOT NULL FROM api_tokens WHERE id = $1`, tokenID).Scan(&used))
	if !used {
		t.Fatal("the token's last use is not recorded")
	}
	_, err = sql.Exec(ctx, `UPDATE api_tokens SET expires_at = now() - interval '1 second' WHERE id = $1`, tokenID)
	check(t, err)
	upload(next(notesUID, "cinotes", notesKey, 0), "dev", token, nil, 401)
	_, err = sql.Exec(ctx, `UPDATE api_tokens SET expires_at = now() + interval '1 day' WHERE id = $1`, tokenID)
	check(t, err)
	check(t, repo.RevokeToken(ctx, tokenID))
	upload(next(notesUID, "cinotes", notesKey, 0), "dev", token, nil, 401)

	// Rate limits count accepted uploads: per app an hour, per developer a day.
	var perApp, perDeveloper int
	check(t, sql.QueryRow(ctx, `SELECT count(*) FILTER (WHERE app_id = 'ci-notes'), count(*) FROM st2_audit
		WHERE actor_id = $1 AND action = 'ci_upload'`, developer).Scan(&perApp, &perDeveloper))
	if perApp != 5 || perDeveloper != 6 {
		t.Fatalf("ci_upload rows: %d for the app, %d for the developer", perApp, perDeveloper)
	}
	workflow.SetCILimits(perApp, 200)
	upload(next(notesUID, "cinotes", notesKey, 0), "dev", oidc(nil), nil, 429)
	workflow.SetCILimits(30, perDeveloper)
	upload(next(extraUID, "ciextra", extraKey, 0), "dev", oidc(extraClaims), nil, 429)
	workflow.SetCILimits(30, 200)
	if got := upload(next(notesUID, "cinotes", notesKey, 0), "dev", oidc(nil), nil, 201); got.State != "approved" {
		t.Fatalf("upload under the limits %+v", got)
	}

	// Removing the link stops its OIDC uploads and revokes its CI key.
	check(t, repo.RemoveRepoLink(ctx, notesLink))
	upload(next(notesUID, "cinotes", devKey, 0), "dev", oidc(nil), nil, 403)
	var revoked bool
	check(t, sql.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM developer_keys WHERE link_id = $1`, notesLink).Scan(&revoked))
	if !revoked {
		t.Fatal("the removed link's CI key is still active")
	}
}
