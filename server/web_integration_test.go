// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/NeoSymbian/store/server/internal/api"
	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/NeoSymbian/store/server/internal/blob"
	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/NeoSymbian/store/server/internal/web"
)

func workflowClient(t *testing.T, ctx context.Context, repo *db.DB, server *httptest.Server, id int64, login string) *http.Client {
	t.Helper()
	seed := sha256.Sum256([]byte(login))
	cookie := base64.RawURLEncoding.EncodeToString(seed[:])
	token := sha256.Sum256([]byte(cookie))
	check(t, repo.SaveSession(ctx, auth.Account{ID: id, Login: login}, token[:], nil, time.Now().Add(time.Hour)))
	jar, err := cookiejar.New(nil)
	check(t, err)
	origin, err := url.Parse(server.URL)
	check(t, err)
	jar.SetCookies(origin, []*http.Cookie{{Name: "__Host-neostore-session", Value: cookie, Path: "/", Secure: true}})
	client := *server.Client()
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

func checkWebPublication(t *testing.T, ctx context.Context, repo *db.DB, blobs *blob.Store, key ed25519.PrivateKey) {
	t.Helper()
	const slug = "web-publication"
	const developer, owner int64 = 5892, 1253
	workflow := db.NewWorkflow(repo, blobs, key)
	site := web.New(repo, workflow)
	mux := http.NewServeMux()
	mux.Handle("/", api.New(repo, blobs, key, api.Options{}))
	site.RegisterPublic(mux)
	server := httptest.NewUnstartedServer(mux)
	login, err := auth.New(auth.Config{Origin: "https://" + server.Listener.Addr().String(),
		OwnerID: owner, ClientID: "fixture-client", ClientSecret: "fixture-secret"}, repo)
	check(t, err)
	console := http.NewServeMux()
	login.Register(console)
	site.RegisterConsole(console, login)
	mux.Handle("/console/", login.Guard(console))
	// Allow an ordinary form to finish quickly while proving a SIS upload
	// can take longer than the server's normal request read timeout.
	server.Config.ReadTimeout = 500 * time.Millisecond
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	developerClient := workflowClient(t, ctx, repo, server, developer, "fixture-developer")
	ownerClient := workflowClient(t, ctx, repo, server, owner, "fixture-owner")
	otherClient := workflowClient(t, ctx, repo, server, 1956, "other-developer")
	public := key.Public().(ed25519.PublicKey)
	const uid uint32 = 0xe0009014
	original := classicFixture(uid, 1)
	digest := fmt.Sprintf("%x", sha256.Sum256(original))
	proof := []byte("private proof for the test package")
	developerCSRF := workflowCSRF(t, developerClient, server.URL)
	ownerCSRF := workflowCSRF(t, ownerClient, server.URL)
	request(t, developerClient, server.URL+"/console/review", nil, 403)
	postForm(t, developerClient, server.URL, "/console/drafts", "wrong", url.Values{"slug": {slug}}, 403)
	draft := postForm(t, developerClient, server.URL, "/console/drafts", developerCSRF, url.Values{"slug": {slug}}, 303)
	if !strings.HasPrefix(draft, "/console/submissions/") {
		t.Fatalf("unexpected draft location %q", draft)
	}
	tail := strings.TrimPrefix(draft, "/console/submissions/")
	postForm(t, developerClient, server.URL, draft+"/listing", developerCSRF, url.Values{
		"name": {"Web Publication"}, "summary": {"Searchable fixture upload"}, "description": {"An integration test listing"},
		"category": {"tools"}, "kind": {"app"}, "licence": {"LicenseRef-Test"},
	}, 303)
	art := fixtureIcon(t, developerClient, server.URL, draft+"/media/icon", developerCSRF)
	artURL := fmt.Sprintf("%s/img/%x", server.URL, sha256.Sum256(art))
	previewURL := server.URL + draft + "/media/icon"
	request(t, client, artURL, nil, 404)
	request(t, otherClient, previewURL, nil, 404)
	_, preview := request(t, developerClient, previewURL, nil, 200)
	if !bytes.Equal(preview, art) {
		t.Fatal("private preview differs from the staged icon")
	}
	postFixtureSIS(t, developerClient, server.URL, draft+"/release", developerCSRF, original, proof)
	postForm(t, developerClient, server.URL, draft+"/submit", developerCSRF, nil, 303)
	_, before := signedIndex(t, client, server.URL, nil, public)
	if bytes.Contains(before, []byte(slug)) {
		t.Fatal("pending listing appeared in public index")
	}
	request(t, client, server.URL+"/apps/"+slug, nil, 404)
	request(t, client, server.URL+"/dl/"+digest, nil, 404)
	request(t, client, artURL, nil, 404)
	_, review := request(t, ownerClient, server.URL+"/console/review/"+tail, nil, 200)
	if !bytes.Contains(review, proof) || !bytes.Contains(review, []byte(digest)) {
		t.Fatal("owner review did not show the proof and extracted digest")
	}
	postForm(t, ownerClient, server.URL, "/console/review/"+tail, ownerCSRF,
		url.Values{"decision": {"approve"}, "note": {"Fixture reviewed"}}, 303)
	_, index := signedIndex(t, client, server.URL, nil, public)
	if !bytes.Contains(index, []byte(digest)) {
		t.Fatalf("approved package missing from signed index: %s", index)
	}
	request(t, client, artURL, nil, 200)
	_, rendered := request(t, client, server.URL+"/apps/"+slug, nil, 200)
	if !bytes.Contains(rendered, []byte(digest)) || bytes.Contains(rendered, proof) {
		t.Fatalf("unexpected public HTML: %s", rendered)
	}
	matches, err := repo.Browse(ctx, "searchable", "app", "tools", 0, 1)
	check(t, err)
	assertIDs(t, matches, []string{slug})
	_, detail := request(t, client, server.URL+"/v1/apps/"+slug, nil, 200)
	approved := decode[catalog.Detail](t, detail).Releases[0]
	if bytes.Contains(detail, proof) || !ed25519.Verify(public, append([]byte(catalog.ApprovalDomain), approved.Approval.Payload...), approved.Approval.Signature) {
		t.Fatal("public detail leaked proof or returned an invalid detached approval")
	}
	downloadURL := server.URL + approved.Download
	h, first := request(t, client, downloadURL, http.Header{"Range": {"bytes=0-15"}}, 206)
	_, rest := request(t, client, downloadURL, http.Header{"Range": {"bytes=16-"}, "If-Range": {h.Get("ETag")}}, 206)
	if !bytes.Equal(append(first, rest...), original) || h.Get("ETag") != `"`+digest+`"` {
		t.Fatal("resumed web release did not match the uploaded package")
	}

	rejectedBytes := classicFixture(uid, 2)
	rejectedDigest := fmt.Sprintf("%x", sha256.Sum256(rejectedBytes))
	draft = postForm(t, developerClient, server.URL, "/console/drafts", developerCSRF, url.Values{"slug": {slug}}, 303)
	postFixtureSIS(t, developerClient, server.URL, draft+"/release", developerCSRF, rejectedBytes, proof)
	postForm(t, developerClient, server.URL, draft+"/submit", developerCSRF, nil, 303)
	postForm(t, ownerClient, server.URL, "/console/review/"+strings.TrimPrefix(draft, "/console/submissions/"), ownerCSRF,
		url.Values{"decision": {"reject"}, "note": {"Sample refusal"}}, 303)
	_, stillPublished := signedIndex(t, client, server.URL, nil, public)
	if !bytes.Equal(stillPublished, index) {
		t.Fatal("rejection changed the public index")
	}
	request(t, client, server.URL+"/dl/"+rejectedDigest, nil, 404)
	request(t, client, downloadURL, nil, 200)

	// Installs: the range from byte 0 and the full download count; the resume from byte 16 does not.
	installs, err := repo.AppInstalls(ctx, developer)
	check(t, err)
	if installs[slug] != 2 {
		t.Fatalf("installs = %d, want 2", installs[slug])
	}
	if _, dash := request(t, developerClient, server.URL+"/console/", nil, 200); !bytes.Contains(dash, []byte(`<td class="num">2</td>`)) {
		t.Fatal("My apps does not show the install count")
	}

	// Suspending a developer signs them out and sends their pending submission back with the note.
	draft = postForm(t, developerClient, server.URL, "/console/drafts", developerCSRF, url.Values{"slug": {slug}}, 303)
	postForm(t, developerClient, server.URL, draft+"/submit", developerCSRF, nil, 303)
	request(t, developerClient, server.URL+"/console/developers", nil, 403)
	suspendPath := fmt.Sprintf("/console/developers/%d/suspend", developer)
	postForm(t, ownerClient, server.URL, suspendPath, ownerCSRF, url.Values{"action": {"suspend"}}, 400)
	postForm(t, ownerClient, server.URL, fmt.Sprintf("/console/developers/%d/suspend", owner), ownerCSRF,
		url.Values{"action": {"suspend"}, "note": {"self"}}, 403)
	postForm(t, ownerClient, server.URL, suspendPath, ownerCSRF, url.Values{"action": {"suspend"}, "note": {"Spam uploads"}}, 303)
	request(t, developerClient, server.URL+"/console/", nil, 303)
	if _, list := request(t, ownerClient, server.URL+"/console/developers", nil, 200); !bytes.Contains(list, []byte("Suspended")) {
		t.Fatal("Developers does not show the suspension")
	}
	bounced, err := workflow.Get(ctx, developer, false, mustID(t, draft))
	check(t, err)
	if bounced.Status != "changes_requested" || bounced.ReviewNote != "Spam uploads" {
		t.Fatalf("pending submission after suspension: %s %q", bounced.Status, bounced.ReviewNote)
	}
	seed := sha256.Sum256([]byte("again"))
	if err := repo.SaveSession(ctx, auth.Account{ID: developer, Login: "fixture-developer"}, seed[:], nil,
		time.Now().Add(time.Hour)); !errors.Is(err, auth.ErrSuspended) {
		t.Fatalf("suspended developer got a session: %v", err)
	}
	postForm(t, ownerClient, server.URL, suspendPath, ownerCSRF, url.Values{"action": {"unsuspend"}, "note": {"Appeal accepted"}}, 303)
	developerClient = workflowClient(t, ctx, repo, server, developer, "fixture-developer")
	developerCSRF = workflowCSRF(t, developerClient, server.URL)

	// Admins: only the owner grants. A granted admin reviews, but can't grant, touch the owner or another
	// admin, or approve their own submission. A revoke applies on the next request.
	const second int64 = 7311
	secondClient := workflowClient(t, ctx, repo, server, second, "fixture-admin")
	secondCSRF := workflowCSRF(t, secondClient, server.URL)
	adminPath := func(id int64) string { return fmt.Sprintf("/console/developers/%d/admin", id) }
	grant := func(note string) url.Values { return url.Values{"action": {"grant"}, "note": {note}} }
	postForm(t, ownerClient, server.URL, adminPath(owner), ownerCSRF, grant("self"), 400)
	postForm(t, ownerClient, server.URL, adminPath(second), ownerCSRF, url.Values{"action": {"grant"}}, 400)
	postForm(t, developerClient, server.URL, adminPath(second), developerCSRF, grant("not mine to give"), 403)
	request(t, secondClient, server.URL+"/console/review", nil, 403)
	postForm(t, ownerClient, server.URL, adminPath(second), ownerCSRF, grant("Co-reviewer"), 303)
	postForm(t, ownerClient, server.URL, adminPath(second), ownerCSRF, grant("again"), 409)
	request(t, secondClient, server.URL+"/console/review", nil, 200)
	if _, list := request(t, ownerClient, server.URL+"/console/developers", nil, 200); bytes.Count(list, []byte(">ADMIN</span>")) != 3 {
		t.Fatal("Developers should mark the owner and the granted admin (plus the header chip)")
	}
	postForm(t, secondClient, server.URL, adminPath(developer), secondCSRF, grant("owner only"), 403)
	for _, target := range []int64{owner, second} {
		postForm(t, secondClient, server.URL, fmt.Sprintf("/console/developers/%d/suspend", target), secondCSRF,
			url.Values{"action": {"suspend"}, "note": {"no"}}, 403)
	}
	postForm(t, ownerClient, server.URL, fmt.Sprintf("/console/developers/%d/suspend", second), ownerCSRF,
		url.Values{"action": {"suspend"}, "note": {"owner may"}}, 303)
	postForm(t, ownerClient, server.URL, fmt.Sprintf("/console/developers/%d/suspend", second), ownerCSRF,
		url.Values{"action": {"unsuspend"}, "note": {"back"}}, 303)
	secondClient = workflowClient(t, ctx, repo, server, second, "fixture-admin")
	secondCSRF = workflowCSRF(t, secondClient, server.URL)
	own := postForm(t, secondClient, server.URL, "/console/drafts", secondCSRF, url.Values{"slug": {"admin-own"}}, 303)
	postForm(t, secondClient, server.URL, "/console/review/"+strings.TrimPrefix(own, "/console/submissions/"), secondCSRF,
		url.Values{"decision": {"approve"}}, 403)
	postForm(t, ownerClient, server.URL, adminPath(second), ownerCSRF, url.Values{"action": {"revoke"}, "note": {"Done"}}, 303)
	request(t, secondClient, server.URL+"/console/review", nil, 403)
}

func mustID(t *testing.T, path string) int64 {
	t.Helper()
	id, err := strconv.ParseInt(strings.TrimPrefix(path, "/console/submissions/"), 10, 64)
	check(t, err)
	return id
}

func fixtureIcon(t *testing.T, client *http.Client, origin, path, csrf string) []byte {
	t.Helper()
	var body, imageBytes bytes.Buffer
	check(t, png.Encode(&imageBytes, image.NewNRGBA(image.Rect(0, 0, 512, 512))))
	form := multipart.NewWriter(&body)
	part, err := form.CreateFormFile("file", "fixture.png")
	check(t, err)
	_, err = part.Write(imageBytes.Bytes())
	check(t, err)
	check(t, form.Close())
	workflowPost(t, client, origin, path, form.FormDataContentType(), csrf, &body, 204)
	return imageBytes.Bytes()
}

var hiddenCSRF = regexp.MustCompile(`name="csrf" value="([^"\s]+)"`)

func workflowCSRF(t *testing.T, client *http.Client, origin string) string {
	t.Helper()
	_, body := request(t, client, origin+"/console/", nil, 200)
	match := hiddenCSRF.FindSubmatch(body)
	if len(match) != 2 {
		t.Fatal("console did not render an authenticated form token")
	}
	return string(match[1])
}

func postForm(t *testing.T, client *http.Client, origin, path, csrf string, form url.Values, status int) string {
	t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set("csrf", csrf)
	return workflowPost(t, client, origin, path, "application/x-www-form-urlencoded", "", strings.NewReader(form.Encode()), status)
}

func postFixtureSIS(t *testing.T, client *http.Client, origin, path, csrf string, pkg, proof []byte) {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	check(t, form.WriteField("source", "fixture source revision"))
	check(t, form.WriteField("licence", "LicenseRef-Test"))
	check(t, form.WriteField("notes", "Test notices"))
	check(t, form.WriteField("proof", string(proof)))
	part, err := form.CreateFormFile("file", "fixture.sis")
	check(t, err)
	_, err = part.Write(pkg)
	check(t, err)
	check(t, form.Close())
	workflowPost(t, client, origin, path, form.FormDataContentType(), csrf, &slowFixtureBody{Reader: &body}, 204)
}

type slowFixtureBody struct {
	io.Reader
	started bool
}

func (b *slowFixtureBody) Read(dst []byte) (int, error) {
	if !b.started {
		b.started = true
		time.Sleep(750 * time.Millisecond)
	}
	return b.Reader.Read(dst)
}

func workflowPost(t *testing.T, client *http.Client, origin, path, kind, csrf string, body io.Reader, status int) string {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+path, body)
	check(t, err)
	req.Header.Set("Origin", origin)
	req.Header.Set("Content-Type", kind)
	if csrf != "" {
		req.Header.Set(auth.CSRFHeader, csrf)
	}
	response, err := client.Do(req)
	check(t, err)
	defer response.Body.Close()
	if response.StatusCode != status {
		message, err := io.ReadAll(response.Body)
		check(t, err)
		t.Fatalf("POST %s = %d, want %d: %s", path, response.StatusCode, status, message)
	}
	return response.Header.Get("Location")
}
