// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func TestAuthExpirationsAndSingleUseState(t *testing.T) {
	if testing.Short() {
		t.Skip("requires Docker for PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image: "postgres:17", ExposedPorts: []string{"5432/tcp"},
			Env: map[string]string{"POSTGRES_PASSWORD": "store-test-password"},
			WaitingFor: wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).WithStartupTimeout(90 * time.Second),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, container)
	requireNoAuthError(t, err)
	endpoint, err := container.Endpoint(ctx, "")
	requireNoAuthError(t, err)
	database, err := Open(ctx, "postgres://postgres:store-test-password@"+endpoint+"/postgres?sslmode=disable")
	requireNoAuthError(t, err)
	defer database.Close()
	requireNoAuthError(t, database.Migrate(ctx))

	digest := func(label string) []byte {
		hash := sha256.Sum256([]byte(label))
		return hash[:]
	}
	account := auth.Account{ID: 42, Login: "fixture"}
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	verifier := strings.Repeat("v", 43)
	requireNoAuthError(t, database.SaveSession(ctx, account, digest("expired session"), nil, past))
	requireNoAuthError(t, database.SaveSession(ctx, account, digest("active session"), nil, future))
	requireNoAuthError(t, database.SaveFlow(ctx, digest("expired flow"), digest("binding"), verifier, past))
	requireNoAuthError(t, database.SaveFlow(ctx, digest("active flow"), digest("binding"), verifier, future))

	if _, err := database.Session(ctx, digest("expired session")); !errors.Is(err, auth.ErrMissing) {
		t.Fatalf("expired session: %v", err)
	}
	if _, err := database.ConsumeFlow(ctx, digest("expired flow"), digest("binding")); !errors.Is(err, auth.ErrMissing) {
		t.Fatalf("expired flow: %v", err)
	}
	requireNoAuthError(t, database.PruneAuth(ctx))
	var sessions, flows int
	requireNoAuthError(t, database.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM console_sessions), (SELECT count(*) FROM console_oauth_flows)`).Scan(&sessions, &flows))
	if sessions != 1 || flows != 1 {
		t.Fatalf("pruning removed active state or retained expired state: %d sessions, %d flows", sessions, flows)
	}

	if _, err := database.ConsumeFlow(ctx, digest("active flow"), digest("other browser")); !errors.Is(err, auth.ErrMissing) {
		t.Fatalf("wrong browser binding: %v", err)
	}
	type result struct {
		verifier string
		err      error
	}
	results := make(chan result, 2)
	for range 2 {
		go func() {
			value, err := database.ConsumeFlow(ctx, digest("active flow"), digest("binding"))
			results <- result{value, err}
		}()
	}
	var consumed, denied int
	for range 2 {
		result := <-results
		switch {
		case result.err == nil && result.verifier == verifier:
			consumed++
		case errors.Is(result.err, auth.ErrMissing):
			denied++
		default:
			t.Fatalf("unexpected consume result: %v", result.err)
		}
	}
	if consumed != 1 || denied != 1 {
		t.Fatalf("concurrent state consumption: %d success, %d rejected", consumed, denied)
	}

	// A granted admin shows in the session at once, and each change is audited.
	const owner = 1
	if err := database.SetAdmin(ctx, owner, 404, true, "unknown"); !errors.Is(err, ErrReviewNotFound) {
		t.Fatalf("grant to an unknown account: %v", err)
	}
	for _, admin := range []bool{true, false} {
		requireNoAuthError(t, database.SetAdmin(ctx, owner, account.ID, admin, "fixture"))
		session, err := database.Session(ctx, digest("active session"))
		requireNoAuthError(t, err)
		if session.Admin != admin {
			t.Fatalf("session admin = %v after SetAdmin(%v)", session.Admin, admin)
		}
	}
	var audited int
	requireNoAuthError(t, database.pool.QueryRow(ctx, `SELECT count(*) FROM st2_audit
		WHERE actor_id = $1 AND action IN ('grant-admin', 'revoke-admin') AND note = 'github:42 fixture'`, owner).Scan(&audited))
	if audited != 2 {
		t.Fatalf("admin audit rows = %d, want 2", audited)
	}

	// Reviews page by page: 51 ratings, some sharing a timestamp, come back as 50 + 1 with no gap or repeat.
	_, err = database.pool.Exec(ctx, `INSERT INTO developers (id, name) VALUES ('paged-dev', 'Paged');
		INSERT INTO apps (id, developer_id, platform, kind, category_id, status) VALUES ('paged', 'paged-dev', 'neo', 'app', 'tools', 'listed');
		INSERT INTO st2_app_owners (app_id, developer_id, github_id) VALUES ('paged', 'paged-dev', 42);
		INSERT INTO ratings (app_id, pubkey, stars, version, ts, signature, updated_at)
			SELECT 'paged', sha256(i::text::bytea), 4, '1.0', i, decode(repeat('00', 64), 'hex'),
				'2026-12-16T00:00:00Z'::timestamptz + (i / 3) * interval '1 second'
			FROM generate_series(1, 51) i`)
	requireNoAuthError(t, err)
	first, err := database.DeveloperReviews(ctx, account.ID, "paged", nil)
	requireNoAuthError(t, err)
	if len(first) != ReviewPage+1 {
		t.Fatalf("first page = %d reviews, want %d", len(first), ReviewPage+1)
	}
	last := first[ReviewPage-1]
	rest, err := database.DeveloperReviews(ctx, account.ID, "paged", &ReviewCursor{UpdatedAt: last.UpdatedAt, AppID: last.AppID, Key: last.Key})
	requireNoAuthError(t, err)
	if len(rest) != 1 || !bytes.Equal(rest[0].Key, first[ReviewPage].Key) {
		t.Fatalf("second page = %d reviews, want the 51st", len(rest))
	}
}

func requireNoAuthError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
