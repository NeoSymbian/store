// SPDX-License-Identifier: Apache-2.0

package ci_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base32"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/NeoSymbian/store/server/internal/ci"
	"github.com/NeoSymbian/store/server/internal/ci/citest"
)

func TestVerify(t *testing.T) {
	issuer := citest.New(t)
	v := &ci.Verifier{Issuer: issuer.URL, JWKS: issuer.URL + "/jwks", Audience: "https://store.example", Client: http.DefaultClient}
	now := time.Now()
	claims := func(change func(map[string]any)) map[string]any {
		c := map[string]any{"iss": issuer.URL, "aud": "https://store.example", "repository": "octo/app",
			"repository_id": "42", "job_workflow_ref": "octo/app/.github/workflows/neostore.yml@refs/heads/main",
			"ref": "refs/heads/main", "event_name": "push", "sha": strings.Repeat("a", 40), "jti": "j1",
			"exp": now.Add(5 * time.Minute).Unix(), "nbf": now.Unix(), "iat": now.Unix()}
		if change != nil {
			change(c)
		}
		return c
	}
	got, err := v.Verify(t.Context(), issuer.Sign(claims(nil), nil), now)
	if err != nil || got.RepositoryID != "42" || got.Ref != "refs/heads/main" || got.JTI != "j1" || got.EventName != "push" {
		t.Fatalf("Verify = %+v, %v", got, err)
	}
	if _, err := v.Verify(t.Context(), issuer.Sign(claims(func(c map[string]any) {
		c["aud"] = []string{"other", "https://store.example"}
	}), nil), now); err != nil {
		t.Fatalf("audience list: %v", err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{
		"bad signature": issuer.Sign(claims(nil), other),
		"expired":       issuer.Sign(claims(func(c map[string]any) { c["exp"] = now.Add(-time.Second).Unix() }), nil),
		"not yet":       issuer.Sign(claims(func(c map[string]any) { c["nbf"] = now.Add(time.Hour).Unix() }), nil),
		"issuer":        issuer.Sign(claims(func(c map[string]any) { c["iss"] = "https://evil.example" }), nil),
		"audience":      issuer.Sign(claims(func(c map[string]any) { c["aud"] = "https://evil.example" }), nil),
		"no jti":        issuer.Sign(claims(func(c map[string]any) { delete(c, "jti") }), nil),
		"not a jwt":     "nst_abc",
		"tampered":      strings.Replace(issuer.Sign(claims(nil), nil), ".", ".e30", 1),
	} {
		if _, err := v.Verify(t.Context(), token, now); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
}

func TestToken(t *testing.T) {
	a, b := ci.NewToken(), ci.NewToken()
	if a == b || !ci.IsToken(a) || ci.IsToken("eyJhbGciOi") || !regexp.MustCompile(`^nst_[a-z2-7]{52}$`).MatchString(a) {
		t.Fatalf("tokens %q %q", a, b)
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(a[4:]))
	if err != nil || len(raw) != 32 {
		t.Fatalf("token body %d bytes, %v", len(raw), err)
	}
	if h := ci.HashToken(a); len(h) != 32 || string(h) == string(ci.HashToken(b)) {
		t.Fatal("hash")
	}
}
