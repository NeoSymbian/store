// SPDX-License-Identifier: Apache-2.0

package db

import (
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
}

func requireNoAuthError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
