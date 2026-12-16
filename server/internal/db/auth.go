// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"
	"time"

	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/jackc/pgx/v5"
)

var _ auth.Store = (*DB)(nil)

func (d *DB) SaveFlow(ctx context.Context, state, binding []byte, verifier string, expires time.Time) error {
	_, err := d.pool.Exec(ctx, `INSERT INTO console_oauth_flows (state_hash, binding_hash, verifier, expires_at)
		VALUES ($1, $2, $3, $4)`, state, binding, verifier, expires)
	return err
}

func (d *DB) ConsumeFlow(ctx context.Context, state, binding []byte) (string, error) {
	var verifier string
	err := d.pool.QueryRow(ctx, `DELETE FROM console_oauth_flows
		WHERE state_hash = $1 AND binding_hash = $2 AND expires_at > now()
		RETURNING verifier`, state, binding).Scan(&verifier)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", auth.ErrMissing
	}
	return verifier, err
}

func (d *DB) SaveSession(ctx context.Context, account auth.Account, token, previous []byte, expires time.Time) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO console_accounts (github_id, github_login)
			VALUES ($1, $2) ON CONFLICT (github_id) DO UPDATE SET github_login = EXCLUDED.github_login`,
			account.ID, account.Login); err != nil {
			return err
		}
		var suspended bool
		if err := tx.QueryRow(ctx, `SELECT suspended_at IS NOT NULL FROM console_accounts WHERE github_id = $1`,
			account.ID).Scan(&suspended); err != nil {
			return err
		}
		if suspended {
			return auth.ErrSuspended
		}
		if len(previous) != 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM console_sessions WHERE token_hash = $1`, previous); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO console_sessions (token_hash, github_id, expires_at)
			VALUES ($1, $2, $3)`, token, account.ID, expires)
		return err
	})
}

func (d *DB) Session(ctx context.Context, token []byte) (auth.Account, error) {
	var account auth.Account
	err := d.pool.QueryRow(ctx, `SELECT a.github_id, a.github_login,
			EXISTS(SELECT 1 FROM console_admins c WHERE c.github_id = a.github_id)
		FROM console_sessions s JOIN console_accounts a ON a.github_id = s.github_id
		WHERE s.token_hash = $1 AND s.expires_at > now() AND a.suspended_at IS NULL`, token).Scan(&account.ID, &account.Login, &account.Admin)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Account{}, auth.ErrMissing
	}
	return account, err
}

func (d *DB) DeleteSession(ctx context.Context, token []byte) error {
	_, err := d.pool.Exec(ctx, `DELETE FROM console_sessions WHERE token_hash = $1`, token)
	return err
}

func (d *DB) PruneAuth(ctx context.Context) error {
	_, err := d.pool.Exec(ctx, `WITH expired_flows AS (
		DELETE FROM console_oauth_flows WHERE state_hash IN (
			SELECT state_hash FROM console_oauth_flows WHERE expires_at <= now()
			ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
		)
	)
	DELETE FROM console_sessions WHERE token_hash IN (
		SELECT token_hash FROM console_sessions WHERE expires_at <= now()
		ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
	)`)
	return err
}
