// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/NeoSymbian/store/server/internal/catalog"
)

var phoneKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, 32))

func post(t *testing.T, h http.Handler, path, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func ratingJSON(k ed25519.PrivateKey, signed, sent catalog.Rating) string {
	body, _ := json.Marshal(map[string]any{"stars": sent.Stars, "text": sent.Text, "version": sent.Version, "ts": sent.TS,
		"pubkey": base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey)),
		"sig":    base64.StdEncoding.EncodeToString(ed25519.Sign(k, catalog.RatingMessage(signed)))})
	return string(body)
}

func TestRatingChecks(t *testing.T) {
	repo := &testRepo{}
	h := New(repo, nil, nil, Options{})
	now := time.Now().Unix()
	good := catalog.Rating{AppID: "app", Stars: 4, Text: "Nice\nreally", Version: "1.2.3", TS: now}
	cases := []struct {
		name   string
		body   string
		status int
	}{
		{"good", ratingJSON(phoneKey, good, good), 204},
		{"replay", ratingJSON(phoneKey, good, good), 409},
		{"other text than signed", ratingJSON(phoneKey, good, catalog.Rating{AppID: "app", Stars: 4, Text: "Bad", Version: "1.2.3", TS: now}), 400},
		{"other app than signed", ratingJSON(phoneKey, catalog.Rating{AppID: "x", Stars: 4, Version: "1.2.3", TS: now + 1},
			catalog.Rating{Stars: 4, Version: "1.2.3", TS: now + 1}), 400},
		{"six stars", ratingJSON(phoneKey, catalog.Rating{AppID: "app", Stars: 6, Version: "1", TS: now}, catalog.Rating{Stars: 6, Version: "1", TS: now}), 400},
		{"future", ratingJSON(phoneKey, catalog.Rating{AppID: "app", Stars: 3, Version: "1", TS: now + 3600}, catalog.Rating{Stars: 3, Version: "1", TS: now + 3600}), 400},
		{"bad version", ratingJSON(phoneKey, catalog.Rating{AppID: "app", Stars: 3, Version: "v1", TS: now}, catalog.Rating{Stars: 3, Version: "v1", TS: now}), 400},
		{"unknown field", `{"stars":3,"extra":1}`, 400},
		{"too large", `{"text":"` + strings.Repeat("a", maxPostBody) + `"}`, 413},
		{"not json", `stars=3`, 400},
	}
	for _, c := range cases {
		if rec := post(t, h, "/v1/apps/app/rating", c.body, nil); rec.Code != c.status {
			t.Errorf("%s: %d, want %d: %s", c.name, rec.Code, c.status, rec.Body)
		}
	}
	if len(repo.ratings) != 1 || repo.ratings[0].Text != "Nice\nreally" {
		t.Fatalf("stored %+v", repo.ratings)
	}
}

// TestRustRatingVector checks the body the phone's store-core signs (crates/store-core/tests/data/rating-vector.json,
// made by its `vector_file_matches` test): the server takes it, a replay is refused and a changed signature is too.
func TestRustRatingVector(t *testing.T) {
	raw, err := os.ReadFile("../../../crates/store-core/tests/data/rating-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		App  string          `json:"app"`
		Body json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	var b ratingBody
	if err := json.Unmarshal(vec.Body, &b); err != nil {
		t.Fatal(err)
	}
	repo := &testRepo{}
	s := &server{repo: repo, limits: newLimiter(), now: func() time.Time { return time.Unix(b.TS, 0) }}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/apps/{id}/rating", s.rate)
	path := "/v1/apps/" + vec.App + "/rating"
	if rec := post(t, mux, path, string(vec.Body), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("phone's rating: %d %s", rec.Code, rec.Body)
	}
	if rec := post(t, mux, path, string(vec.Body), nil); rec.Code != http.StatusConflict {
		t.Fatalf("replay: %d, want 409", rec.Code)
	}
	sig, _ := base64.StdEncoding.DecodeString(b.Sig)
	sig[0] ^= 1 // same ts: the signature is checked before the replay
	b.Sig = base64.StdEncoding.EncodeToString(sig)
	forged, _ := json.Marshal(b)
	if rec := post(t, mux, path, string(forged), nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("forged: %d, want 400", rec.Code)
	}
	if len(repo.ratings) != 1 || repo.ratings[0].Stars != 4 || repo.ratings[0].Text != "Runs great.\nSound \"works\" now." {
		t.Fatalf("stored %+v", repo.ratings)
	}
}

func TestRatingRateLimitPerKey(t *testing.T) {
	h := New(&testRepo{}, nil, nil, Options{})
	now := time.Now().Unix()
	var last int
	for i := range keyBurst + 1 {
		r := catalog.Rating{AppID: "app", Stars: 3, Version: "1", TS: now - 60 + int64(i)}
		last = post(t, h, "/v1/apps/app/rating", ratingJSON(phoneKey, r, r), nil).Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("burst + 1 ratings from one key: %d", last)
	}
}

func TestClientAddressAndIPLimit(t *testing.T) {
	s := &server{opts: Options{TrustCFConnectingIP: true}}
	req := httptest.NewRequest("POST", "/", nil)
	req.RemoteAddr = "127.0.0.1:5000"
	req.Header.Set("CF-Connecting-IP", "203.0.113.7")
	if got := s.clientIP(req); got != "203.0.113.7" {
		t.Fatalf("trusted CF address: %s", got)
	}
	s.opts.TrustCFConnectingIP = false
	if got := s.clientIP(req); got != "127.0.0.1" {
		t.Fatalf("untrusted CF address used: %s", got)
	}
	h := New(&testRepo{}, nil, nil, Options{})
	codes := map[int]int{}
	for range ipBurst + 1 {
		codes[post(t, h, "/v1/updates", `{"installed":[]}`, nil).Code]++
	}
	if codes[200] != ipBurst || codes[429] != 1 {
		t.Fatalf("per-address limit: %v", codes)
	}
}

func TestUpdatesAndIndexTarget(t *testing.T) {
	repo := &testRepo{}
	h := New(repo, nil, phoneKey, Options{})
	if rec := post(t, h, "/v1/updates", `{"device":"bonito","installed":[{"uid":3774873620,"code":2}]}`, nil); rec.Code != 200 ||
		strings.TrimSpace(rec.Body.String()) != "[]" || repo.abi != catalog.DefaultABI || repo.device != "bonito" ||
		len(repo.installed) != 1 || repo.installed[0].UID != 0xE1000014 {
		t.Fatalf("updates: %d %s %+v", rec.Code, rec.Body, repo)
	}
	many := `{"installed":[` + strings.TrimSuffix(strings.Repeat(`{"uid":1,"code":1},`, maxInstalled+1), ",") + `]}`
	if rec := post(t, h, "/v1/updates", many, nil); rec.Code != 400 {
		t.Fatalf("too many installed pairs: %d", rec.Code)
	}
	if rec := post(t, h, "/v1/updates", `{"device":"Bad Device"}`, nil); rec.Code != 400 {
		t.Fatalf("bad device: %d", rec.Code)
	}
	request(t, h, "/v1/index?abi=elf64&device=sargo", nil, 200)
	if repo.abi != "elf64" || repo.device != "sargo" {
		t.Fatalf("index target %s %s", repo.abi, repo.device)
	}
	request(t, h, "/v1/index?abi=x86", nil, 400)
	request(t, h, "/healthz", nil, 200)
	request(t, h, "/v1/apps/app/reviews?sort=worst", nil, 400)
}

func TestReportChecks(t *testing.T) {
	repo := &testRepo{}
	h := New(repo, nil, nil, Options{})
	reviewed := strings.Repeat("ab", 32)
	now := time.Now().Unix()
	body := func(msg []byte) string {
		b, _ := json.Marshal(map[string]any{"reason": "spam", "ts": now,
			"pubkey": base64.StdEncoding.EncodeToString(phoneKey.Public().(ed25519.PublicKey)),
			"sig":    base64.StdEncoding.EncodeToString(ed25519.Sign(phoneKey, msg))})
		return string(b)
	}
	if rec := post(t, h, "/v1/apps/app/reviews/"+reviewed+"/report", body(catalog.ReportMessage("app", reviewed, now, "spam")), nil); rec.Code != 204 {
		t.Fatalf("report: %d %s", rec.Code, rec.Body)
	}
	if rec := post(t, h, "/v1/apps/app/reviews/"+reviewed+"/report", body(catalog.ReportMessage("app", reviewed, now, "other")), nil); rec.Code != 400 {
		t.Fatalf("forged report: %d", rec.Code)
	}
	if rec := post(t, h, "/v1/apps/app/reviews/zz/report", body(nil), nil); rec.Code != 404 {
		t.Fatalf("bad reviewed key: %d", rec.Code)
	}
	if repo.reports != 1 {
		t.Fatalf("reports stored: %d", repo.reports)
	}
}
