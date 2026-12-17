// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/NeoSymbian/store/server/internal/mail"
	"github.com/NeoSymbian/store/server/internal/reports"
)

type reportStore struct{ made []db.NewReport }

func (r *reportStore) CreateAppReport(_ context.Context, in db.NewReport) (db.AppReport, string, error) {
	r.made = append(r.made, in)
	return db.AppReport{Tracker: "NSR-ABC234", App: in.App, Kind: in.Kind, Email: in.Email, Via: in.Via}, "tok+en", nil
}

func (r *reportStore) AppReport(context.Context, string, string, bool) (db.AppReport, error) {
	return db.AppReport{}, db.ErrReviewNotFound
}

func (r *reportStore) AddReportMessage(context.Context, string, string, string, string, string) error {
	return nil
}

type sentMail struct{ sent []mail.Message }

func (m *sentMail) Send(_ context.Context, msg mail.Message) error {
	m.sent = append(m.sent, msg)
	return nil
}

// TestRustReportVector checks the report the phone's store-core signs (crates/store-core/tests/data/report-vector.json,
// made by its `report::tests::vector_file_matches` test): the server takes it and answers the tracker and status
// link, and a changed signature is refused.
func TestRustReportVector(t *testing.T) {
	raw, err := os.ReadFile("../../../crates/store-core/tests/data/report-vector.json")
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
	var b appReportBody
	if err := json.Unmarshal(vec.Body, &b); err != nil {
		t.Fatal(err)
	}
	store, sent := &reportStore{}, &sentMail{}
	desk := &reports.Desk{Store: store, Mail: sent, Origin: "https://store.neosymbian.org"}
	s := &server{repo: &testRepo{}, limits: newLimiter(), opts: Options{Reports: desk},
		now: func() time.Time { return time.Unix(b.TS, 0) }}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/apps/{id}/reports", s.reportApp)
	path := "/v1/apps/" + vec.App + "/reports"
	rec := post(t, mux, path, string(vec.Body), nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("phone's report: %d %s", rec.Code, rec.Body)
	}
	var reply appReportReply
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if reply.Tracker != "NSR-ABC234" || reply.StatusURL != "https://store.neosymbian.org/r/NSR-ABC234?t=tok%2Ben" {
		t.Fatalf("reply %+v", reply)
	}
	if len(store.made) != 1 || store.made[0].Kind != "rights" || store.made[0].Email != "author@example.org" ||
		store.made[0].Via != "phone" || store.made[0].Text != "I wrote this app.\nPlease take it \"down\"." {
		t.Fatalf("stored %+v", store.made)
	}
	if len(sent.sent) == 0 || sent.sent[0].To != "author@example.org" {
		t.Fatalf("confirmation mail: %+v", sent.sent)
	}
	sig, _ := base64.StdEncoding.DecodeString(b.Sig)
	sig[0] ^= 1
	b.Sig = base64.StdEncoding.EncodeToString(sig)
	forged, _ := json.Marshal(b)
	if rec := post(t, mux, path, string(forged), nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("forged: %d, want 400", rec.Code)
	}
	if len(store.made) != 1 {
		t.Fatalf("a forged report was stored: %+v", store.made)
	}
}
