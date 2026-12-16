// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NeoSymbian/store/server/internal/api"
	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/NeoSymbian/store/server/internal/blob"
	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/NeoSymbian/store/server/internal/npk/npktest"
	"github.com/NeoSymbian/store/server/internal/web"
)

// checkNPKAndRatings walks ST3's server side and ST8: a developer registers a key and UIDs, publishes a signed .npk
// that the owner approves with one system capability; phones see it per ABI, get it from /v1/updates, rate and
// report it, and the owner hides a review.
func checkNPKAndRatings(t *testing.T, ctx context.Context, repo *db.DB, blobs *blob.Store, key ed25519.PrivateKey) {
	t.Helper()
	const slug = "npk-tasks"
	const developer, owner, other int64 = 7101, 1253, 7102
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
	server.StartTLS()
	t.Cleanup(server.Close)
	client := server.Client()
	devClient := workflowClient(t, ctx, repo, server, developer, "npk-developer")
	ownerClient := workflowClient(t, ctx, repo, server, owner, "npk-owner")
	otherClient := workflowClient(t, ctx, repo, server, other, "npk-other")
	devCSRF := workflowCSRF(t, devClient, server.URL)
	ownerCSRF := workflowCSRF(t, ownerClient, server.URL)
	otherCSRF := workflowCSRF(t, otherClient, server.URL)
	storeKey := key.Public().(ed25519.PublicKey)

	// Keys and UIDs.
	devKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, 32))
	devPub := devKey.Public().(ed25519.PublicKey)
	postForm(t, devClient, server.URL, "/console/keys", devCSRF,
		url.Values{"label": {"build box"}, "pubkey": {hex.EncodeToString(devPub)}}, 303)
	postForm(t, otherClient, server.URL, "/console/keys", otherCSRF,
		url.Values{"label": {"stolen"}, "pubkey": {base64.StdEncoding.EncodeToString(devPub)}}, 409)
	postForm(t, devClient, server.URL, "/console/uids", devCSRF, nil, 303)
	postForm(t, devClient, server.URL, "/console/uids", devCSRF, nil, 303) // idempotent
	ranges, err := repo.UIDRanges(ctx, developer)
	check(t, err)
	if len(ranges) != 1 || ranges[0].Last-ranges[0].First != 0xFF {
		t.Fatalf("unexpected UID ranges %v", ranges)
	}
	_, keysPage := request(t, devClient, server.URL+"/console/keys", nil, 200)
	if !bytes.Contains(keysPage, []byte(hex.EncodeToString(devPub))) || !bytes.Contains(keysPage, []byte(ranges[0].String())) {
		t.Fatal("keys page does not show the key and the UID block")
	}

	// A signed .npk asking for a user and a system capability.
	uid := ranges[0].First
	const readDeviceData = 1 << 4
	exe := npktest.E32(uid, uid, 0, npktest.NetworkServices|readDeviceData, 600)
	manifest := strings.Replace(npktest.Manifest(uid, "tasks", "1.0.0", 3, "e32-aarch32", exe, ""),
		`caps = ["NetworkServices"]`, `caps = ["NetworkServices", "ReadDeviceData"]`, 1)
	pkg := npktest.Build(manifest, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}}, devKey)
	digest := fmt.Sprintf("%x", sha256.Sum256(pkg))

	draft := postForm(t, devClient, server.URL, "/console/drafts", devCSRF, url.Values{"slug": {slug}}, 303)
	tail := strings.TrimPrefix(draft, "/console/submissions/")
	postForm(t, devClient, server.URL, draft+"/listing", devCSRF, url.Values{
		"name": {"Tasks"}, "summary": {"To-dos with reminders"}, "description": {"A NeoSymbian app"},
		"category": {"tools"}, "kind": {"app"}, "licence": {"Apache-2.0"},
	}, 303)
	fixtureIcon(t, devClient, server.URL, draft+"/media/icon", devCSRF)
	// Another developer can't publish a package signed with this developer's key.
	otherDraft := postForm(t, otherClient, server.URL, "/console/drafts", otherCSRF, url.Values{"slug": {"npk-thief"}}, 303)
	postPackage(t, otherClient, server.URL, otherDraft+"/release", otherCSRF, "tasks.npk", pkg, 400)
	// An .npk signed by an unregistered key is refused.
	unknown := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, 32))
	postPackage(t, devClient, server.URL, draft+"/release", devCSRF, "tasks.npk",
		npktest.Build(manifest, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}}, unknown), 400)
	postPackage(t, devClient, server.URL, draft+"/release", devCSRF, "tasks.npk", pkg, 204)
	postForm(t, devClient, server.URL, draft+"/submit", devCSRF, nil, 303)

	_, review := request(t, ownerClient, server.URL+"/console/review/"+tail, nil, 200)
	for _, want := range []string{"Read from manifest.toml", `name="cap" value="ReadDeviceData"`, hex.EncodeToString(devPub), "e32-aarch32"} {
		if !bytes.Contains(review, []byte(want)) {
			t.Fatalf("review page lacks %q", want)
		}
	}
	if bytes.Contains(review, []byte(`value="NetworkServices"`)) {
		t.Fatal("review offers a user capability as a system grant")
	}
	postForm(t, ownerClient, server.URL, "/console/review/"+tail, ownerCSRF, url.Values{
		"decision": {"approve"}, "note": {"Reviewed"}, "cap": {"ReadDeviceData", "TCB"},
	}, 303)

	// Per-ABI index, detail and approval.
	_, index := signedIndex(t, client, server.URL, nil, storeKey)
	app := findSummary(t, index, slug)
	if app.SHA256 == nil || *app.SHA256 != digest || app.Key == nil || *app.Key != "tasks" || *app.Code != 3 ||
		*app.ABI != "e32-aarch32" || *app.Format != "npk" || *app.UID != uid {
		t.Fatalf("index entry %+v", app)
	}
	_, elf := request(t, client, server.URL+"/v1/index?abi=elf64", nil, 200)
	if bytes.Contains(elf, []byte(`"id":"`+slug+`"`)) {
		t.Fatalf("an app with only e32-aarch32 releases is listed for elf64 phones: %s", elf)
	}
	request(t, client, server.URL+"/v1/index?abi=arm64", nil, 400)
	_, detailBody := request(t, client, server.URL+"/v1/apps/"+slug, nil, 200)
	release := decode[catalog.Detail](t, detailBody).Releases[0]
	var record catalog.ApprovalRecord
	check(t, json.Unmarshal(release.Approval.Payload, &record))
	if !ed25519.Verify(storeKey, append([]byte(catalog.ApprovalDomain), release.Approval.Payload...), release.Approval.Signature) ||
		record.Format != "npk" || record.ABI != "e32-aarch32" || record.UID != uid || record.SHA256 != digest ||
		!slices.Equal(record.ApprovedSystemCaps, []string{"ReadDeviceData"}) {
		t.Fatalf("approval %s", release.Approval.Payload)
	}
	h, body := request(t, client, server.URL+release.Download, nil, 200)
	if h.Get("Content-Type") != catalog.NPKMIME || !bytes.Equal(body, pkg) {
		t.Fatal("download is not the uploaded .npk")
	}

	// Updates.
	updates := postJSON[[]catalog.Update](t, client, server.URL+"/v1/updates",
		fmt.Sprintf(`{"abi":"e32-aarch32","device":"bonito","installed":[{"uid":%d,"code":1}]}`, uid), 200)
	if len(updates) != 1 || updates[0].SHA256 != digest || updates[0].AppID != slug {
		t.Fatalf("updates %+v", updates)
	}
	for _, body := range []string{
		fmt.Sprintf(`{"installed":[{"uid":%d,"code":3}]}`, uid),
		fmt.Sprintf(`{"abi":"elf64","installed":[{"uid":%d,"code":0}]}`, uid),
	} {
		if got := postJSON[[]catalog.Update](t, client, server.URL+"/v1/updates", body, 200); len(got) != 0 {
			t.Fatalf("%s: unexpected updates %+v", body, got)
		}
	}
	postJSON[map[string]string](t, client, server.URL+"/v1/updates", `{"abi":"x","installed":[]}`, 400)

	// Ratings: one per device, newer replaces older, forged and replayed are refused.
	phone1 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32))
	phone2 := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{2}, 32))
	now := time.Now().Unix()
	rate := func(k ed25519.PrivateKey, stars int, text string, ts int64, status int) {
		t.Helper()
		r := catalog.Rating{AppID: slug, Stars: stars, Text: text, Version: "1.0.0", TS: ts}
		body, _ := json.Marshal(map[string]any{"stars": stars, "text": text, "version": "1.0.0", "ts": ts,
			"pubkey": base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)),
			"sig":    base64.StdEncoding.EncodeToString(ed25519.Sign(k, catalog.RatingMessage(r)))})
		postJSON[json.RawMessage](t, client, server.URL+"/v1/apps/"+slug+"/rating", string(body), status)
	}
	rate(phone1, 4, "Great", now-5, 204)
	rate(phone1, 4, "Great", now-5, 409) // replay
	rate(phone1, 2, "Changed my mind", now-4, 204)
	rate(phone2, 5, "Love it", now-3, 204)
	rate(phone2, 5, "Love it", now-3600, 400) // stale clock
	forged, _ := json.Marshal(map[string]any{"stars": 1, "text": "x", "version": "1.0.0", "ts": now,
		"pubkey": base64.StdEncoding.EncodeToString(phone1.Public().(ed25519.PublicKey)),
		"sig":    base64.StdEncoding.EncodeToString(ed25519.Sign(phone2, []byte("x")))})
	postJSON[json.RawMessage](t, client, server.URL+"/v1/apps/"+slug+"/rating", string(forged), 400)

	detail := decode[catalog.Detail](t, get(t, client, server.URL+"/v1/apps/"+slug))
	if !slices.Equal(detail.RatingHistogram, []int{0, 1, 0, 0, 1}) || *detail.Rating != 3.5 || detail.RatingCount != 2 ||
		len(detail.TopReviews) != 2 || detail.TopReviews[0].Text != "Love it" {
		t.Fatalf("ratings in detail: %+v", detail)
	}
	page := decode[catalog.ReviewPage](t, get(t, client, server.URL+"/v1/apps/"+slug+"/reviews?sort=low"))
	phone1Hex := hex.EncodeToString(phone1.Public().(ed25519.PublicKey))
	if len(page.Reviews) != 2 || page.Reviews[0].Key != phone1Hex || page.Reviews[0].Device != strings.ToUpper(phone1Hex[:4]) {
		t.Fatalf("reviews %+v", page)
	}
	request(t, client, server.URL+"/v1/apps/"+slug+"/reviews?cursor=bogus", nil, 400)

	// Report, then the owner hides the review.
	reportMsg := catalog.ReportMessage(slug, phone1Hex, now, "spam")
	reportBody, _ := json.Marshal(map[string]any{"reason": "spam", "ts": now,
		"pubkey": base64.StdEncoding.EncodeToString(phone2.Public().(ed25519.PublicKey)),
		"sig":    base64.StdEncoding.EncodeToString(ed25519.Sign(phone2, reportMsg))})
	postJSON[json.RawMessage](t, client, server.URL+"/v1/apps/"+slug+"/reviews/"+phone1Hex+"/report", string(reportBody), 204)
	request(t, devClient, server.URL+"/console/reports", nil, 403)
	_, reports := request(t, ownerClient, server.URL+"/console/reports", nil, 200)
	if !bytes.Contains(reports, []byte("Changed my mind")) || !bytes.Contains(reports, []byte("Reason: spam")) {
		t.Fatal("reports page lacks the reported review")
	}
	postForm(t, ownerClient, server.URL, "/console/ratings/"+slug+"/"+phone1Hex, ownerCSRF, url.Values{"action": {"hide"}}, 303)
	detail = decode[catalog.Detail](t, get(t, client, server.URL+"/v1/apps/"+slug))
	if !slices.Equal(detail.RatingHistogram, []int{0, 0, 0, 0, 1}) || *detail.Rating != 5 || len(detail.TopReviews) != 1 {
		t.Fatalf("hidden review still counted: %+v", detail)
	}
	// A hidden rating stays hidden when its device posts again.
	rate(phone1, 3, "Again", now, 204)
	_, index = signedIndex(t, client, server.URL, nil, storeKey)
	if app := findSummary(t, index, slug); *app.Rating != 5 || app.RatingCount != 1 {
		t.Fatalf("index rating %+v", app)
	}

	// The code must rise within an ABI: refused at submit, with the reason.
	next := npktest.Simple(devKey, uid, "tasks", "1.0.1", 3, "e32-aarch32")
	draft = postForm(t, devClient, server.URL, "/console/drafts", devCSRF, url.Values{"slug": {slug}}, 303)
	postPackage(t, devClient, server.URL, draft+"/release", devCSRF, "tasks.npk", next, 204)
	postForm(t, devClient, server.URL, draft+"/submit", devCSRF, nil, 409)
}

func postPackage(t *testing.T, client *http.Client, origin, path, csrf, name string, pkg []byte, status int) {
	t.Helper()
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	check(t, form.WriteField("source", "github.com/example/tasks@abc123"))
	check(t, form.WriteField("licence", "Apache-2.0"))
	check(t, form.WriteField("notes", ""))
	check(t, form.WriteField("proof", ""))
	part, err := form.CreateFormFile("file", name)
	check(t, err)
	_, err = part.Write(pkg)
	check(t, err)
	check(t, form.Close())
	workflowPost(t, client, origin, path, form.FormDataContentType(), csrf, &body, status)
}

func postJSON[T any](t *testing.T, client *http.Client, url, body string, status int) T {
	t.Helper()
	response, err := client.Post(url, "application/json", strings.NewReader(body))
	check(t, err)
	defer response.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(response.Body)
	if response.StatusCode != status {
		t.Fatalf("POST %s = %d, want %d: %s", url, response.StatusCode, status, buf.Bytes())
	}
	var value T
	if buf.Len() > 0 {
		check(t, json.Unmarshal(buf.Bytes(), &value))
	}
	return value
}

func get(t *testing.T, client *http.Client, url string) []byte {
	t.Helper()
	_, body := request(t, client, url, nil, 200)
	return body
}

func findSummary(t *testing.T, index []byte, id string) catalog.Summary {
	t.Helper()
	for _, app := range decode[[]catalog.Summary](t, index) {
		if app.ID == id {
			return app
		}
	}
	t.Fatalf("%s missing from index", id)
	return catalog.Summary{}
}
