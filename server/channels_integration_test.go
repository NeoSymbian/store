// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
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
	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/NeoSymbian/store/server/internal/npk/npktest"
	"github.com/NeoSymbian/store/server/internal/web"
)

// checkSystemChannels walks NS18: the owner holds NeoSymbian's UID block and publishes Phone's first release from the
// console; a build then uploads the next one with the package key alone, it is approved on Dev at once, Dev phones
// (with a new enough protocol) see it, and the owner promotes it to Stable.
func checkSystemChannels(t *testing.T, ctx context.Context, repo *db.DB, blobs *blob.Store, key ed25519.PrivateKey) {
	t.Helper()
	const slug = "neo-phone"
	const owner, other int64 = 8001, 8002
	const phoneUID = 0xE0005001
	workflow := db.NewWorkflow(repo, blobs, key)
	site := web.New(repo, workflow)
	mux := http.NewServeMux()
	mux.Handle("/", api.New(repo, blobs, key, api.Options{}))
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
	ownerClient := workflowClient(t, ctx, repo, server, owner, "system-owner")
	otherClient := workflowClient(t, ctx, repo, server, other, "system-other")
	ownerCSRF := workflowCSRF(t, ownerClient, server.URL)
	otherCSRF := workflowCSRF(t, otherClient, server.URL)
	storeKey := key.Public().(ed25519.PublicKey)

	// The system block has one holder, and the console allocator never hands it out.
	check(t, repo.GrantSystemUIDs(ctx, owner))
	check(t, repo.GrantSystemUIDs(ctx, owner))
	if err := repo.GrantSystemUIDs(ctx, other); !errors.Is(err, db.ErrReviewConflict) {
		t.Fatalf("a second holder got the system block: %v", err)
	}
	postForm(t, otherClient, server.URL, "/console/uids", otherCSRF, nil, 303)
	otherRanges, err := repo.UIDRanges(ctx, other)
	check(t, err)
	if len(otherRanges) != 1 || otherRanges[0].First < 0xE1000000 {
		t.Fatalf("third-party block %v", otherRanges)
	}

	sysKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x51}, 32))
	postForm(t, ownerClient, server.URL, "/console/keys", ownerCSRF,
		url.Values{"label": {"atlas builds"}, "pubkey": {hex.EncodeToString(sysKey.Public().(ed25519.PublicKey))}}, 303)
	phone := func(version string, code uint64, protocol string, signer ed25519.PrivateKey) []byte {
		exe := npktest.E32(phoneUID, phoneUID, 0, npktest.NetworkServices, 700)
		m := npktest.Manifest(phoneUID, "phone", version, code, "e32-aarch32", exe, "")
		if protocol != "" {
			m = strings.Replace(m, "format = 1", "format = 1\n[requires]\nprotocol = \""+protocol+"\"", 1)
		}
		return npktest.Build(m, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}}, signer)
	}

	// The first release goes through the console and lands on Stable.
	first := phone("1.0.0", 2612160900, "", sysKey)
	draft := postForm(t, ownerClient, server.URL, "/console/drafts", ownerCSRF, url.Values{"slug": {slug}}, 303)
	postForm(t, ownerClient, server.URL, draft+"/listing", ownerCSRF, url.Values{
		"name": {"Phone"}, "summary": {"Calls and the dialer"}, "description": {"NeoSymbian's Phone app"},
		"category": {"tools"}, "kind": {"app"}, "licence": {"GPL-3.0"},
	}, 303)
	fixtureIcon(t, ownerClient, server.URL, draft+"/media/icon", ownerCSRF)
	postPackage(t, ownerClient, server.URL, draft+"/release", ownerCSRF, "phone.npk", first, 204)
	postForm(t, ownerClient, server.URL, draft+"/submit", ownerCSRF, nil, 303)
	postForm(t, ownerClient, server.URL, "/console/review/"+strings.TrimPrefix(draft, "/console/submissions/"), ownerCSRF,
		url.Values{"decision": {"approve"}, "note": {"First system release"}}, 303)

	// Builds upload with the package's key.
	upload := func(pkg []byte, signer ed25519.PrivateKey, channel string, ts int64, status int) db.MachineResult {
		t.Helper()
		sum := sha256.Sum256(pkg)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/dev/releases?channel="+channel, bytes.NewReader(pkg))
		check(t, err)
		req.Header.Set(web.UploadHeader, strconv.FormatInt(ts, 10)+"."+hex.EncodeToString(ed25519.Sign(signer, db.UploadMessage(sum, channel, ts))))
		resp, err := client.Do(req)
		check(t, err)
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		if resp.StatusCode != status {
			t.Fatalf("upload = %d, want %d: %s", resp.StatusCode, status, buf.Bytes())
		}
		var result db.MachineResult
		if status == http.StatusCreated {
			check(t, json.Unmarshal(buf.Bytes(), &result))
		}
		return result
	}
	now := time.Now().Unix()
	next := phone("1.0.1", 2612161000, "1.20", sysKey)
	stranger := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x52}, 32))
	upload(next, stranger, "dev", now, 400)                                     // the signature isn't the package's key
	upload(next, sysKey, "dev", now-3600, 400)                                  // stale
	upload(next, sysKey, "stable", now, 400)                                    // Stable only by promotion
	upload(phone("1.0.1", 2612161000, "", stranger), stranger, "dev", now, 400) // unregistered key
	got := upload(next, sysKey, "dev", now, 201)
	if got.Status != "approved" || got.App != slug || got.Code != 2612161000 {
		t.Fatalf("machine upload %+v", got)
	}
	upload(next, sysKey, "dev", now, 409) // the same version again
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/dev/releases?channel=dev", bytes.NewReader(next))
	check(t, err)
	resp, err := client.Do(req)
	check(t, err)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an upload without %s = %d", web.UploadHeader, resp.StatusCode)
	}

	// Stable phones keep 1.0.0; Dev phones with protocol 1.20 (or no protocol filter) get 1.0.1, older ones don't.
	codeIn := func(query string) (uint64, string) {
		t.Helper()
		_, body := request(t, client, server.URL+"/v1/index"+query, nil, 200)
		app := findSummary(t, body, slug)
		return *app.Code, *app.Channel
	}
	_, stable := signedIndex(t, client, server.URL, nil, storeKey)
	if app := findSummary(t, stable, slug); *app.Code != 2612160900 || *app.Channel != "stable" || *app.UID != phoneUID {
		t.Fatalf("stable index entry %+v", app)
	}
	for query, want := range map[string]uint64{
		"?channel=dev": 2612161000, "?channel=dev&protocol=1.20": 2612161000,
		"?channel=dev&protocol=1.19": 2612160900, "?channel=stable&protocol=1.20": 2612160900,
	} {
		if code, _ := codeIn(query); code != want {
			t.Fatalf("index%s has code %d, want %d", query, code, want)
		}
	}
	request(t, client, server.URL+"/v1/index?channel=beta", nil, 400)
	request(t, client, server.URL+"/v1/index?protocol=one", nil, 400)
	if got := len(decode[catalog.Detail](t, get(t, client, server.URL+"/v1/apps/"+slug+"?channel=dev")).Releases); got != 2 {
		t.Fatalf("dev detail has %d releases", got)
	}
	if got := decode[catalog.Detail](t, get(t, client, server.URL+"/v1/apps/"+slug)).Releases; len(got) != 1 || got[0].Channel != "stable" {
		t.Fatalf("stable detail releases %+v", got)
	}
	installed := fmt.Sprintf(`"installed":[{"uid":%d,"code":2612160900}]`, phoneUID)
	if u := postJSON[[]catalog.Update](t, client, server.URL+"/v1/updates", `{"channel":"dev","protocol":"1.20",`+installed+`}`, 200); len(u) != 1 ||
		u[0].Code != 2612161000 || u[0].Channel != "dev" || u[0].Protocol != "1.20" {
		t.Fatalf("dev updates %+v", u)
	}
	for _, body := range []string{`{` + installed + `}`, `{"channel":"dev","protocol":"1.19",` + installed + `}`} {
		if u := postJSON[[]catalog.Update](t, client, server.URL+"/v1/updates", body, 200); len(u) != 0 {
			t.Fatalf("%s: unexpected updates %+v", body, u)
		}
	}

	// Only the owner promotes; afterwards Stable phones get 1.0.1 and nothing waits.
	request(t, otherClient, server.URL+"/console/dev", nil, 403)
	_, page := request(t, ownerClient, server.URL+"/console/dev", nil, 200)
	if !bytes.Contains(page, []byte(slug)) || !bytes.Contains(page, []byte("2612161000")) {
		t.Fatal("the Dev releases page lacks Phone 1.0.1")
	}
	promote := url.Values{"app": {slug}, "abi": {"e32-aarch32"}, "code": {"2612161000"}}
	postForm(t, otherClient, server.URL, "/console/dev/promote", otherCSRF, promote, 403)
	postForm(t, ownerClient, server.URL, "/console/dev/promote", ownerCSRF, promote, 303)
	postForm(t, ownerClient, server.URL, "/console/dev/promote", ownerCSRF, promote, 404)
	if code, channel := codeIn(""); code != 2612161000 || channel != "stable" {
		t.Fatalf("after promotion the stable index has %d (%s)", code, channel)
	}
	if _, page = request(t, ownerClient, server.URL+"/console/dev", nil, 200); bytes.Contains(page, []byte("2612161000")) {
		t.Fatal("a promoted release still waits on the Dev releases page")
	}

	// ST16: a built-in app's first build makes its listing ("Built-in apps", the licence and source the build sent,
	// the package's icon) and goes to Dev at once; a second build reuses it.
	const clockUID = 0xE0008001
	var iconPNG bytes.Buffer
	check(t, png.Encode(&iconPNG, image.NewNRGBA(image.Rect(0, 0, 512, 512))))
	clock := func(version string, code uint64) []byte {
		exe := npktest.E32(clockUID, clockUID, 0, npktest.NetworkServices, 700)
		m := npktest.Manifest(clockUID, "clock", version, code, "e32-aarch32", exe, "[app]\nicon = \"icon.png\"\n")
		return npktest.Build(m, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}, {Name: "icon.png", Data: iconPNG.Bytes()}}, sysKey)
	}
	const src = "https://github.com/NeoSymbian/datetime/tree/0123456789abcdef0123456789abcdef01234567"
	sourced := func(pkg []byte, licence, source string, status int) db.MachineResult {
		t.Helper()
		ts := time.Now().Unix()
		sum := sha256.Sum256(pkg)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/dev/releases?channel=dev", bytes.NewReader(pkg))
		check(t, err)
		req.Header.Set(web.UploadHeader, strconv.FormatInt(ts, 10)+"."+hex.EncodeToString(ed25519.Sign(sysKey, db.UploadMessage(sum, "dev", ts))))
		req.Header.Set(web.LicenceHeader, licence)
		req.Header.Set(web.SourceHeader, source)
		resp, err := client.Do(req)
		check(t, err)
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		if resp.StatusCode != status {
			t.Fatalf("clock upload = %d, want %d: %s", resp.StatusCode, status, buf.Bytes())
		}
		var result db.MachineResult
		if status == http.StatusCreated {
			check(t, json.Unmarshal(buf.Bytes(), &result))
		}
		return result
	}
	c1 := clock("0.1.40", 2612170900)
	sourced(c1, "", "", 400)                                       // a first release needs its licence and source
	sourced(c1, "MIT", src, 400)                                   // not one of ours
	sourced(c1, "Apache-2.0", "https://example.com/datetime", 400) // not a NeoSymbian repo at a commit
	if got := sourced(c1, "Apache-2.0", src, 201); got.Status != "approved" || got.App != "clock" {
		t.Fatalf("first built-in release %+v", got)
	}
	detail := decode[catalog.Detail](t, get(t, client, server.URL+"/v1/apps/clock?channel=dev"))
	if detail.Category != db.SystemCategory || detail.Licence != "Apache-2.0" || detail.SourceURL != src ||
		detail.Icon == nil || detail.Texts["en"].Name != "Test app" || len(detail.Releases) != 1 || detail.Releases[0].Channel != "dev" {
		t.Fatalf("built-in listing %+v", detail)
	}
	if code, _ := codeIn("?channel=dev"); code == 0 {
		t.Fatal("the dev index lost Phone")
	}
	_, stableNow := signedIndex(t, client, server.URL, nil, storeKey)
	if bytes.Contains(stableNow, []byte(`"clock"`)) {
		t.Fatal("a Dev-only built-in app shows on Stable")
	}
	if got := sourced(clock("0.1.41", 2612171000), "", "", 201); got.App != "clock" || got.Status != "approved" {
		t.Fatalf("second built-in release %+v", got)
	}
	// a build that died mid-upload left a draft: the next build drops it instead of hitting the open-draft rule
	if _, err := workflow.CreateDraft(ctx, owner, "system-owner", "clock"); err != nil {
		t.Fatal(err)
	}
	if got := sourced(clock("0.1.42", 2612171010), "", "", 201); got.Status != "approved" {
		t.Fatalf("built-in release over a stale draft %+v", got)
	}

	// Another developer's unknown key still needs a console listing first.
	otherKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x53}, 32))
	postForm(t, otherClient, server.URL, "/console/keys", otherCSRF,
		url.Values{"label": {"ci"}, "pubkey": {hex.EncodeToString(otherKey.Public().(ed25519.PublicKey))}}, 303)
	theirs := npktest.Simple(otherKey, otherRanges[0].First, "theirs", "1.0.0", 2612171100, "e32-aarch32")
	ts := time.Now().Unix()
	sum := sha256.Sum256(theirs)
	req, err = http.NewRequestWithContext(ctx, http.MethodPost, server.URL+"/v1/dev/releases?channel=dev", bytes.NewReader(theirs))
	check(t, err)
	req.Header.Set(web.UploadHeader, strconv.FormatInt(ts, 10)+"."+hex.EncodeToString(ed25519.Sign(otherKey, db.UploadMessage(sum, "dev", ts))))
	req.Header.Set(web.LicenceHeader, "Apache-2.0")
	req.Header.Set(web.SourceHeader, src)
	resp, err = client.Do(req)
	check(t, err)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("another developer's first machine upload = %d, want 404", resp.StatusCode)
	}
}
