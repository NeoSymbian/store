// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/NeoSymbian/store/server/internal/api"
	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/NeoSymbian/store/server/internal/blob"
	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/NeoSymbian/store/server/internal/mail"
	"github.com/NeoSymbian/store/server/internal/reports"
	"github.com/NeoSymbian/store/server/internal/web"
)

// checkClassicCatalogue walks ST20's catalogue side (NS22, NS24, NS23's Hide): an archive.org package imported to Dev
// as untested, a C grade refused on Stable, a grade applied and promoted, a regrade proposal that takes it back to Dev,
// and a hidden listing that a re-import doesn't list again.
func checkClassicCatalogue(t *testing.T, ctx context.Context, repo *db.DB, blobs *blob.Store, key ed25519.PrivateKey) {
	t.Helper()
	const slug = "classic-graded"
	const owner int64 = 9101
	const uid uint32 = 0x2000ABCD
	workflow := db.NewWorkflow(repo, blobs, key)
	site := web.New(repo, workflow)
	mux := http.NewServeMux()
	server := httptest.NewUnstartedServer(mux)
	sent := &mailRecorder{}
	desk := &reports.Desk{Store: repo, Mail: sent, Origin: "https://" + server.Listener.Addr().String(),
		AdminEmail: "admin@example.org", InboundAddress: "inbox@inbound.example.org", InboundSecret: "inbound-secret"}
	site.WithReports(desk, repo)
	mux.Handle("/", api.New(repo, blobs, key, api.Options{Reports: desk}))
	mux.Handle("POST /hooks/mail", http.HandlerFunc(desk.Inbound))
	site.RegisterPublic(mux)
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
	ownerClient := workflowClient(t, ctx, repo, server, owner, "classic-owner")
	csrf := workflowCSRF(t, ownerClient, server.URL)

	dir := t.TempDir()
	check(t, os.WriteFile(filepath.Join(dir, "proof.txt"), []byte("archive.org/details/example-item example.sis"), 0600))
	check(t, os.WriteFile(filepath.Join(dir, "game.sis"), classicFixtureWithName(uid, 1, "Graded Game"), 0600))
	listing := catalog.Listing{
		ID: slug, DeveloperID: "sample-studio", Platform: "s60", Kind: "app", Category: "tools",
		Texts: map[string]catalog.Text{"en": {Name: "Graded Game",
			Description: "Originally by Sample Studio, 2009. Shared from archive.org/details/example-item, unmodified, non-commercial."}},
		Release: &catalog.ReleaseInput{Package: "game.sis", Source: "https://archive.org/details/example-item",
			Licence: "archive.org public, non-commercial", LicenceProof: "proof.txt", ApprovedBy: "test operator",
			Channel: catalog.ChannelDev, Compat: &catalog.Compat{Grade: "untested"}},
	}
	importOne := func(l catalog.Listing) error {
		return catalog.ImportWithKey(ctx, repo, blobs, writeManifest(t, dir, catalog.Manifest{Version: 1, Apps: []catalog.Listing{l}}), key)
	}
	inIndex := func(query string) *catalog.Summary {
		t.Helper()
		_, body := request(t, client, server.URL+"/v1/index"+query, nil, 200)
		for _, s := range decode[[]catalog.Summary](t, body) {
			if s.ID == slug && s.Version != nil {
				return &s
			}
		}
		return nil
	}

	// Below B never goes to Stable, from an import or a promotion.
	bad := listing
	bad.Release = &catalog.ReleaseInput{}
	*bad.Release = *listing.Release
	bad.Release.Channel, bad.Release.Compat = "", &catalog.Compat{Grade: "C"}
	if err := importOne(bad); err == nil {
		t.Fatal("a C-graded release was imported to Stable")
	}
	check(t, importOne(listing))
	if inIndex("") != nil {
		t.Fatal("an untested Dev release is in the Stable index")
	}
	if s := inIndex("?channel=dev"); s == nil || s.Grade == nil || *s.Grade != "untested" || *s.Channel != "dev" {
		t.Fatalf("dev index entry %+v", s)
	}
	first, err := repo.DiffGrades(ctx, []db.GradeChange{{App: slug, Version: "1.0.0", Compat: catalog.Compat{Grade: "untested"}}})
	check(t, err)
	code := first[0].Code
	if err := workflow.Promote(ctx, owner, slug, catalog.DefaultABI, code); !errors.Is(db.GradeRefusal(err), db.ErrReviewInvalid) {
		t.Fatalf("promoting an untested release: %v", err)
	}

	// The operator grades it A; the owner promotes it.
	diffs, err := repo.DiffGrades(ctx, []db.GradeChange{{App: slug, Version: "1.0.0",
		Compat: catalog.Compat{Grade: "A", TestedBuild: "2026-12-16-test", TestedAt: "2026-12-16", Device: "bonito"}}})
	check(t, err)
	if len(diffs) != 1 || diffs[0].Before == nil || diffs[0].Before.Grade != "untested" {
		t.Fatalf("grade diff %+v", diffs)
	}
	check(t, repo.ApplyGrades(ctx, owner, diffs, "test"))
	check(t, workflow.Promote(ctx, owner, slug, catalog.DefaultABI, code))
	if s := inIndex(""); s == nil || *s.Grade != "A" || *s.Channel != "stable" {
		t.Fatalf("stable index entry %+v", s)
	}
	detail := decode[catalog.Detail](t, get(t, client, server.URL+"/v1/apps/"+slug))
	if len(detail.Releases) != 1 || detail.Releases[0].Compat == nil || detail.Releases[0].Compat.Device != "bonito" {
		t.Fatalf("detail releases %+v", detail.Releases)
	}

	// A regrade run proposes D; approving it on the Grades page takes the release back to Dev.
	diffs, err = repo.DiffGrades(ctx, []db.GradeChange{{App: slug, Version: "1.0.0",
		Compat: catalog.Compat{Grade: "D", Issues: []string{"KERN-EXEC 3 in avkon.dll ordinal 1234"}}}})
	check(t, err)
	check(t, repo.ProposeGrades(ctx, diffs, "2026-12-17-test"))
	check(t, repo.ProposeGrades(ctx, diffs, "2026-12-17-test")) // replaces the open one
	proposals, err := repo.GradeProposals(ctx)
	check(t, err)
	if len(proposals) != 1 || proposals[0].Proposed.Grade != "D" || proposals[0].Before.Grade != "A" {
		t.Fatalf("proposals %+v", proposals)
	}
	if inIndex("") == nil {
		t.Fatal("a proposal changed the index before approval")
	}
	postForm(t, ownerClient, server.URL, "/console/grades/"+strconv.FormatInt(proposals[0].ID, 10), csrf,
		url.Values{"decision": {"approve"}}, 303)
	if inIndex("") != nil {
		t.Fatal("a D-graded release stayed on Stable")
	}
	if s := inIndex("?channel=dev"); s == nil || *s.Grade != "D" {
		t.Fatalf("dev entry after the regrade %+v", s)
	}

	sha := *inIndex("?channel=dev").SHA256

	// Hide (a rights request): out of every index and download; a re-import doesn't list it again; Unhide does.
	postForm(t, ownerClient, server.URL, "/console/hidden", csrf, url.Values{"action": {"hide"}, "app": {slug}, "note": {"NSR-TEST01"}}, 303)
	if inIndex("?channel=dev") != nil {
		t.Fatal("a hidden app is in the dev index")
	}
	request(t, client, server.URL+"/dl/"+sha, nil, 404)
	metadata := listing
	metadata.Release = nil
	check(t, importOne(metadata))
	if inIndex("?channel=dev") != nil {
		t.Fatal("a re-import listed a hidden app")
	}
	postForm(t, ownerClient, server.URL, "/console/hidden", csrf, url.Values{"action": {"show"}, "app": {slug}}, 303)
	if inIndex("?channel=dev") == nil {
		t.Fatal("List again didn't bring the app back")
	}
	postForm(t, ownerClient, server.URL, "/console/hidden", csrf, url.Values{"action": {"show"}, "app": {slug}}, 404)

	// Back on Stable as B (the website shows Stable only), for the reports.
	diffs, err = repo.DiffGrades(ctx, []db.GradeChange{{App: slug, Version: "1.0.0",
		Compat: catalog.Compat{Grade: "B", Issues: []string{"No sound"}}}})
	check(t, err)
	check(t, repo.ApplyGrades(ctx, owner, diffs, "test"))
	check(t, workflow.Promote(ctx, owner, slug, catalog.DefaultABI, code))
	if _, body := request(t, client, server.URL+"/apps/"+slug, nil, 200); !bytes.Contains(body, []byte("Works with issues")) ||
		!bytes.Contains(body, []byte("No sound")) {
		t.Fatalf("the app page lacks its grade: %s", body)
	}
	checkAppReports(t, client, ownerClient, server.URL, csrf, slug, sent)
}

type mailRecorder struct {
	mu   sync.Mutex
	sent []mail.Message
}

func (m *mailRecorder) Send(_ context.Context, msg mail.Message) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, msg)
	return nil
}

func (m *mailRecorder) take() []mail.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.sent
	m.sent = nil
	return out
}

// checkAppReports walks NS23: a signed phone report, a web rights request with its status page, the mail out, a reply
// by mail, the console's answer and status, and the rate limit.
func checkAppReports(t *testing.T, client, ownerClient *http.Client, base, csrf, slug string, sent *mailRecorder) {
	t.Helper()
	device := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x77}, 32))
	phoneReport := func(kind, email, text string, sign ed25519.PrivateKey, status int) string {
		t.Helper()
		ts := time.Now().Unix()
		sig := ed25519.Sign(sign, catalog.AppReportMessage(slug, kind, email, ts, text))
		body, _ := json.Marshal(map[string]any{"kind": kind, "email": email, "text": text, "ts": ts,
			"pubkey": base64.StdEncoding.EncodeToString(device.Public().(ed25519.PublicKey)),
			"sig":    base64.StdEncoding.EncodeToString(sig)})
		resp, err := client.Post(base+"/v1/apps/"+slug+"/reports", "application/json", bytes.NewReader(body))
		check(t, err)
		defer resp.Body.Close()
		reply, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != status {
			t.Fatalf("phone report %s: %d %s", kind, resp.StatusCode, reply)
		}
		if status != 201 {
			return ""
		}
		var got struct {
			Tracker   string `json:"tracker"`
			StatusURL string `json:"status_url"`
		}
		check(t, json.Unmarshal(reply, &got))
		if !strings.HasPrefix(got.StatusURL, base+"/r/"+got.Tracker+"?t=") {
			t.Fatalf("phone report reply %s", reply)
		}
		return got.Tracker
	}
	phoneReport("broken", "", "Crashes after the splash screen", ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x78}, 32)), 400)
	phoneReport("rights", "", "Please remove it", device, 400) // a rights request needs an email
	tracker := phoneReport("broken", "", "Crashes after the splash screen", device, 201)
	if m := sent.take(); len(m) != 1 || m[0].To != "admin@example.org" || !strings.Contains(m[0].Subject, tracker) {
		t.Fatalf("mail after a phone report without email: %+v", m)
	}

	// The web form: a rights request, then its status page.
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noRedirect.PostForm(base+"/apps/"+slug+"/report", url.Values{"kind": {"rights"}, "email": {"Rights@Example.org"},
		"name": {"Sample Studio"}, "text": {"We own this game and ask for its removal."}})
	check(t, err)
	check(t, resp.Body.Close())
	status := resp.Header.Get("Location")
	if resp.StatusCode != 303 || !strings.HasPrefix(status, "/r/NSR-") {
		t.Fatalf("web report: %d %q", resp.StatusCode, status)
	}
	rights := strings.TrimPrefix(status[:strings.Index(status, "?")], "/r/")
	if _, body := request(t, client, base+status, nil, 200); !bytes.Contains(body, []byte("ask for its removal")) {
		t.Fatal("the status page lacks the report")
	}
	request(t, client, base+"/r/"+rights+"?t=wrong", nil, 404)
	m := sent.take()
	if len(m) != 2 || m[0].To != "Rights@Example.org" || m[0].ReplyTo != "inbox+"+rights+"@inbound.example.org" ||
		!strings.Contains(m[0].Text, base+status) || m[1].To != "admin@example.org" {
		t.Fatalf("mail after a web report: %+v", m)
	}

	// A reply by mail joins the thread only from the report's address and with the webhook's password.
	hook := func(from, password string, code int) {
		t.Helper()
		body := fmt.Sprintf(`{"MailboxHash":%q,"FromFull":{"Email":%q},"TextBody":"quoted","StrippedTextReply":"Our licence is attached."}`, rights, from)
		req, err := http.NewRequest(http.MethodPost, base+"/hooks/mail", strings.NewReader(body))
		check(t, err)
		req.SetBasicAuth("postmark", password)
		resp, err := client.Do(req)
		check(t, err)
		check(t, resp.Body.Close())
		if resp.StatusCode != code {
			t.Fatalf("inbound mail from %s: %d", from, resp.StatusCode)
		}
	}
	hook("rights@example.org", "wrong", 401)
	hook("someone@else.example", "inbound-secret", 200)
	hook("rights@example.org", "inbound-secret", 200)
	_, page := request(t, ownerClient, base+"/console/app-reports/"+rights, nil, 200)
	if bytes.Count(page, []byte("Our licence is attached.")) != 1 || !bytes.Contains(page, []byte("Hide "+slug)) {
		t.Fatalf("console thread: %s", page)
	}
	sent.take()

	// The store answers and waits for the requester; the requester's web reply reopens it.
	postForm(t, ownerClient, base, "/console/app-reports/"+rights, csrf,
		url.Values{"text": {"Thanks, could you send a link to the licence?"}, "status": {"waiting"}}, 303)
	if m := sent.take(); len(m) != 1 || m[0].To != "Rights@Example.org" || !strings.Contains(m[0].Text, "waiting") {
		t.Fatalf("mail after the store's answer: %+v", m)
	}
	token := status[strings.Index(status, "?t=")+3:]
	resp, err = noRedirect.PostForm(base+"/r/"+rights, url.Values{"t": {token}, "text": {"Here it is."}})
	check(t, err)
	check(t, resp.Body.Close())
	if _, page := request(t, ownerClient, base+"/console/app-reports?status=open&kind=rights", nil, 200); resp.StatusCode != 303 ||
		!bytes.Contains(page, []byte(rights)) {
		t.Fatalf("a requester's reply didn't reopen the report (%d)", resp.StatusCode)
	}

	// Five reports an hour from one phone: it has sent one; four more pass, the sixth is refused.
	for range 4 {
		phoneReport("info", "", "The description is wrong", device, 201)
	}
	phoneReport("info", "", "The description is wrong", device, 429)
	if _, body := request(t, client, base+"/apps/"+slug, nil, 200); !bytes.Contains(body, []byte("/apps/"+slug+"/report?kind=rights")) {
		t.Fatal("the app page has no removal link")
	}
}
