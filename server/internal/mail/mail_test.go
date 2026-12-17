// SPDX-License-Identifier: Apache-2.0

package mail

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPostmarkSend(t *testing.T) {
	var got map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Postmark-Server-Token") != "token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"ErrorCode":10,"Message":"bad token"}`))
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"ErrorCode":0,"Message":"OK"}`))
	}))
	defer server.Close()
	p := Postmark{Token: "token", From: "NeoStore <store@neosymbian.org>", Endpoint: server.URL}
	err := p.Send(context.Background(), Message{To: "a@example.org", Subject: "s", Text: "t", ReplyTo: "in+NSR-ABCDEF@x.org"})
	if err != nil || got["To"] != "a@example.org" || got["ReplyTo"] != "in+NSR-ABCDEF@x.org" || got["MessageStream"] != "outbound" {
		t.Fatalf("send: %v %v", err, got)
	}
	p.Token = "wrong"
	if err := p.Send(context.Background(), Message{To: "a@example.org"}); err == nil {
		t.Fatal("a refused send returned no error")
	}
}
