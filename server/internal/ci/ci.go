// SPDX-License-Identifier: Apache-2.0

// Package ci checks what authorises a CI upload (NS19): a GitHub Actions OIDC token (RS256, keys from GitHub's JWKS)
// or a NeoStore API token (nst_…, kept as sha256 only).
package ci

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// GitHub's OIDC issuer and its key set.
const (
	GitHubIssuer = "https://token.actions.githubusercontent.com"
	GitHubJWKS   = GitHubIssuer + "/.well-known/jwks"
)

// Claims are the GitHub OIDC claims an upload is checked against.
type Claims struct {
	Issuer         string          `json:"iss"`
	Audience       json.RawMessage `json:"aud"` // a string or a list
	Repository     string          `json:"repository"`
	RepositoryID   string          `json:"repository_id"` // GitHub sends it as a string
	JobWorkflowRef string          `json:"job_workflow_ref"`
	Ref            string          `json:"ref"`
	EventName      string          `json:"event_name"`
	Environment    string          `json:"environment"`
	SHA            string          `json:"sha"`
	JTI            string          `json:"jti"`
	Expires        int64           `json:"exp"`
	NotBefore      int64           `json:"nbf"`
	IssuedAt       int64           `json:"iat"`
}

// Verifier checks GitHub OIDC tokens. Issuer and JWKS are GitHub's in production and a test server's in tests.
type Verifier struct {
	Issuer, JWKS, Audience string
	Client                 *http.Client

	mu             sync.Mutex
	keys           map[string]*rsa.PublicKey
	fetched, tried time.Time
}

// GitHub verifies tokens from GitHub Actions minted for audience (the store's origin).
func GitHub(audience string) *Verifier {
	return &Verifier{Issuer: GitHubIssuer, JWKS: GitHubJWKS, Audience: audience, Client: &http.Client{Timeout: 10 * time.Second}}
}

// leeway allows for clock skew between GitHub and the store on nbf and iat.
const leeway = time.Minute

// Verify checks the token's RS256 signature, issuer, audience and lifetime, and returns its claims.
func (v *Verifier) Verify(ctx context.Context, token string, now time.Time) (Claims, error) {
	var claims Claims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, errors.New("the token is not a JWT")
	}
	var header struct{ Alg, Kid string }
	if err := decodePart(parts[0], &header); err != nil || header.Alg != "RS256" || header.Kid == "" {
		return claims, errors.New("the token's header is not RS256 with a key id")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return claims, errors.New("the token's signature is not base64url")
	}
	key, err := v.key(ctx, header.Kid)
	if err != nil {
		return claims, err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig) != nil {
		return claims, errors.New("the token's signature does not verify")
	}
	if err := decodePart(parts[1], &claims); err != nil {
		return claims, errors.New("the token's claims are not JSON")
	}
	var audiences []string
	if json.Unmarshal(claims.Audience, &audiences) != nil {
		var one string
		_ = json.Unmarshal(claims.Audience, &one)
		audiences = []string{one}
	}
	switch {
	case claims.Issuer != v.Issuer:
		return claims, fmt.Errorf("the token was not issued by %s", v.Issuer)
	case !slices.Contains(audiences, v.Audience):
		return claims, fmt.Errorf("the token's audience is not %s", v.Audience)
	case claims.Expires == 0 || !now.Before(time.Unix(claims.Expires, 0)):
		return claims, errors.New("the token has expired")
	case time.Unix(claims.NotBefore, 0).After(now.Add(leeway)) || time.Unix(claims.IssuedAt, 0).After(now.Add(leeway)):
		return claims, errors.New("the token is not valid yet")
	case claims.JTI == "" || len(claims.JTI) > 128:
		return claims, errors.New("the token has no jti")
	}
	return claims, nil
}

func decodePart(part string, v any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// key returns the JWKS key kid. The set is cached for an hour and fetched again (at most once a minute) for an
// unknown kid, so GitHub's key rotation is picked up. The fetch runs without the lock, and a failed one keeps the
// cached keys.
func (v *Verifier) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	key, known := v.keys[kid]
	due := time.Since(v.tried) >= time.Minute && (!known || time.Since(v.fetched) >= time.Hour)
	if due {
		v.tried = time.Now()
	}
	v.mu.Unlock()
	if !due {
		if known {
			return key, nil
		}
		return nil, errors.New("the token's key is not in the issuer's key set")
	}
	keys, err := v.fetch(ctx)
	if err != nil {
		if known {
			return key, nil
		}
		return nil, fmt.Errorf("the OIDC key set is unavailable: %w", err)
	}
	v.mu.Lock()
	v.keys, v.fetched = keys, time.Now()
	v.mu.Unlock()
	if key, ok := keys[kid]; ok {
		return key, nil
	}
	return nil, errors.New("the token's key is not in the issuer's key set")
}

func (v *Verifier) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.JWKS, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", v.JWKS, resp.Status)
	}
	var set struct {
		Keys []struct{ Kty, Kid, N, E string }
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		n, errN := base64.RawURLEncoding.DecodeString(k.N)
		e, errE := base64.RawURLEncoding.DecodeString(k.E)
		if k.Kty != "RSA" || k.Kid == "" || errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		exp := new(big.Int).SetBytes(e)
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exp.Int64())}
	}
	return keys, nil
}

// TokenPrefix starts every API token.
const TokenPrefix = "nst_"

var tokenText = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewToken makes an API token: nst_ and 32 random bytes in lowercase base32. The store keeps only HashToken of it.
func NewToken() string {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw) // crypto/rand.Read never fails
	return TokenPrefix + strings.ToLower(tokenText.EncodeToString(raw))
}

// IsToken says whether a bearer credential is an API token (else it is an OIDC JWT).
func IsToken(bearer string) bool { return strings.HasPrefix(bearer, TokenPrefix) }

// HashToken is what the store keeps of a token.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}
