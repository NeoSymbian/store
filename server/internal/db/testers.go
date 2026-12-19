// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// codeAlphabet has no I, L, O, 0 or 1, so a code read aloud or typed on a phone is unambiguous.
const codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"

// InviteCode lets phones that hold it see an app's Dev releases (ST19).
type InviteCode struct {
	ID        int64
	App       string
	Code      string
	CreatedAt time.Time
	ExpiresAt *time.Time
	RevokedAt *time.Time
	Uses      int64
}

// APIToken is an API token as the console lists it; the token itself is shown once, when it is made.
type APIToken struct {
	ID                   int64
	Label                string
	Apps, Channels       []string
	CreatedAt, ExpiresAt time.Time
	LastUsedAt           *time.Time
	RevokedAt            *time.Time
}

// NewInviteCode makes an invite code for one of the developer's apps, valid for days (0: until revoked, at most 365).
func (d *DB) NewInviteCode(ctx context.Context, githubID int64, app string, days int) (InviteCode, error) {
	item := InviteCode{App: app}
	if days < 0 || days > 365 {
		return item, fmt.Errorf("%w: an invite code expires after 1 to 365 days, or never", ErrReviewInvalid)
	}
	code := make([]byte, 8)
	for i := range code {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(codeAlphabet))))
		if err != nil {
			return item, err
		}
		code[i] = codeAlphabet[n.Int64()]
	}
	item.Code = string(code)
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `INSERT INTO invite_codes (app_id, code, created_by, expires_at)
			SELECT o.app_id, $3, $2, CASE WHEN $4 > 0 THEN now() + make_interval(days => $4) END
			FROM st2_app_owners o WHERE o.app_id = $1 AND o.github_id = $2
			RETURNING id, created_at, expires_at`, app, githubID, item.Code, days).Scan(&item.ID, &item.CreatedAt, &item.ExpiresAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReviewNotFound
		}
		if err != nil {
			return err
		}
		return workflowAudit(ctx, tx, nil, githubID, app, "invite_new", strconv.FormatInt(item.ID, 10))
	})
	return item, err
}

// InviteCodes lists an app's invite codes, newest first.
func (d *DB) InviteCodes(ctx context.Context, app string) ([]InviteCode, error) {
	rows, err := d.pool.Query(ctx, `SELECT id, app_id, code, created_at, expires_at, revoked_at, uses
		FROM invite_codes WHERE app_id = $1 ORDER BY id DESC`, app)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[InviteCode])
}

// RevokeInviteCode revokes an invite code of one of the developer's apps: phones drop its Dev releases on their next
// refresh.
func (d *DB) RevokeInviteCode(ctx context.Context, githubID, id int64) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var app string
		err := tx.QueryRow(ctx, `UPDATE invite_codes c SET revoked_at = now() WHERE c.id = $1 AND c.revoked_at IS NULL
			AND EXISTS (SELECT 1 FROM st2_app_owners o WHERE o.app_id = c.app_id AND o.github_id = $2) RETURNING c.app_id`,
			id, githubID).Scan(&app)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReviewNotFound
		}
		if err != nil {
			return err
		}
		return workflowAudit(ctx, tx, nil, githubID, app, "invite_revoke", strconv.FormatInt(id, 10))
	})
}

// TestApps resolves the invite codes a phone sent (X-Neo-Tests) to the apps they open, counting a use of each valid
// code. Unknown, expired and revoked codes are ignored.
func (d *DB) TestApps(ctx context.Context, codes []string) ([]string, error) {
	rows, err := d.pool.Query(ctx, `UPDATE invite_codes SET uses = uses + 1
		WHERE code = ANY ($1) AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now()) RETURNING app_id`, codes)
	if err != nil {
		return nil, err
	}
	apps, err := pgx.CollectRows(rows, pgx.RowTo[string])
	return slices.Compact(slices.Sorted(slices.Values(apps))), err
}

// Tokens lists a developer's API tokens, newest first.
func (d *DB) Tokens(ctx context.Context, githubID int64) ([]APIToken, error) {
	rows, err := d.pool.Query(ctx, `SELECT id, label, apps, channels, created_at, expires_at, last_used_at, revoked_at
		FROM api_tokens WHERE github_id = $1 ORDER BY id DESC`, githubID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[APIToken])
}
