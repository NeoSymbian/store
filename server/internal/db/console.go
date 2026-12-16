// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// CountDownload records one download start of a package.
func (d *DB) CountDownload(ctx context.Context, sha string) error {
	_, err := d.pool.Exec(ctx, `INSERT INTO release_downloads (sha256, downloads) VALUES ($1, 1)
		ON CONFLICT (sha256) DO UPDATE SET downloads = release_downloads.downloads + 1`, sha)
	return err
}

// AppInstalls sums the download starts of every release of a developer's apps, by app.
func (d *DB) AppInstalls(ctx context.Context, githubID int64) (map[string]int64, error) {
	rows, err := d.pool.Query(ctx, `SELECT r.app_id, sum(c.downloads)::bigint FROM releases r
		JOIN release_downloads c ON c.sha256 = r.sha256
		JOIN st2_app_owners o ON o.app_id = r.app_id
		WHERE o.github_id = $1 GROUP BY r.app_id`, githubID)
	if err != nil {
		return nil, err
	}
	installs := map[string]int64{}
	var app string
	var count int64
	_, err = pgx.ForEachRow(rows, []any{&app, &count}, func() error {
		installs[app] = count
		return nil
	})
	return installs, err
}

// OwnerReview is a rating on one of the developer's apps, as the console shows it.
type OwnerReview struct {
	AppID, Device, Text, Version string
	Stars                        int
	Hidden                       bool
	UpdatedAt                    time.Time
	// Key is the device key, for the page cursor only.
	Key []byte
}

// ReviewCursor is the last review of a page: the next page starts after it.
type ReviewCursor struct {
	UpdatedAt time.Time
	AppID     string
	Key       []byte
}

// ReviewPage is how many reviews the console shows at once.
const ReviewPage = 50

// DeveloperReviews lists the newest ratings on a developer's apps, optionally for one app, ReviewPage+1 at most
// (the extra one tells the caller that more follow), starting after the cursor.
func (d *DB) DeveloperReviews(ctx context.Context, githubID int64, app string, after *ReviewCursor) ([]OwnerReview, error) {
	var at *time.Time
	var afterApp string
	var afterKey []byte
	if after != nil {
		at, afterApp, afterKey = &after.UpdatedAt, after.AppID, after.Key
	}
	rows, err := d.pool.Query(ctx, `SELECT r.app_id, r.pubkey, r.body, r.version, r.stars, r.hidden, r.updated_at
		FROM ratings r JOIN st2_app_owners o ON o.app_id = r.app_id
		WHERE o.github_id = $1 AND ($2 = '' OR r.app_id = $2)
			AND ($3::timestamptz IS NULL OR (r.updated_at, r.app_id, r.pubkey) < ($3, $4, $5))
		ORDER BY r.updated_at DESC, r.app_id DESC, r.pubkey DESC LIMIT $6`,
		githubID, app, at, afterApp, afterKey, ReviewPage+1)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (OwnerReview, error) {
		var r OwnerReview
		err := row.Scan(&r.AppID, &r.Key, &r.Text, &r.Version, &r.Stars, &r.Hidden, &r.UpdatedAt)
		// The same short device id the phone API gives (the first 4 hex digits of the key).
		r.Device = strings.ToUpper(hex.EncodeToString(r.Key))[:4]
		return r, err
	})
}

// Developer is a console account as the admin's Developers page shows it.
type Developer struct {
	ID            int64
	Login         string
	Apps          int
	ActiveKeys    int
	Ranges        []UIDRange
	LastActivity  *time.Time
	SuspendedAt   *time.Time
	SuspendedNote string
	// Admin is a granted admin (console_admins); the owner is not in that table.
	Admin bool
}

const developerQuery = `SELECT a.github_id, a.github_login,
	(SELECT count(*) FROM st2_app_owners o WHERE o.github_id = a.github_id)::int,
	(SELECT count(*) FROM developer_keys k WHERE k.github_id = a.github_id AND k.revoked_at IS NULL)::int,
	COALESCE((SELECT array_agg(u.first_uid ORDER BY u.first_uid) FROM uid_ranges u WHERE u.github_id = a.github_id), '{}'),
	COALESCE((SELECT array_agg(u.last_uid ORDER BY u.first_uid) FROM uid_ranges u WHERE u.github_id = a.github_id), '{}'),
	(SELECT max(t.created_at) FROM st2_audit t WHERE t.actor_id = a.github_id),
	a.suspended_at, a.suspended_note,
	EXISTS(SELECT 1 FROM console_admins c WHERE c.github_id = a.github_id)
	FROM console_accounts a`

func scanDeveloper(row pgx.CollectableRow) (Developer, error) {
	var dev Developer
	var first, last []int64
	err := row.Scan(&dev.ID, &dev.Login, &dev.Apps, &dev.ActiveKeys, &first, &last, &dev.LastActivity,
		&dev.SuspendedAt, &dev.SuspendedNote, &dev.Admin)
	for i := range first {
		dev.Ranges = append(dev.Ranges, UIDRange{uint32(first[i]), uint32(last[i])})
	}
	return dev, err
}

// Developers lists every console account, the most recently active first.
func (d *DB) Developers(ctx context.Context) ([]Developer, error) {
	rows, err := d.pool.Query(ctx, developerQuery+` ORDER BY 7 DESC NULLS LAST, a.github_login LIMIT 500`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanDeveloper)
}

// Developer reads one console account.
func (d *DB) Developer(ctx context.Context, githubID int64) (Developer, error) {
	rows, err := d.pool.Query(ctx, developerQuery+` WHERE a.github_id = $1`, githubID)
	if err != nil {
		return Developer{}, err
	}
	dev, err := pgx.CollectExactlyOneRow(rows, scanDeveloper)
	if errors.Is(err, pgx.ErrNoRows) {
		return Developer{}, ErrReviewNotFound
	}
	return dev, err
}

// SetSuspended suspends or restores a developer. Suspending signs them out and returns their pending submissions
// with the note, so nothing of theirs waits in the queue; their listed apps stay listed.
func (d *DB) SetSuspended(ctx context.Context, adminID, githubID int64, suspended bool, note string) error {
	note = strings.TrimSpace(note)
	if githubID == adminID || note == "" || len(note) > 2000 {
		return fmt.Errorf("%w: give a note, and you cannot suspend yourself", ErrReviewInvalid)
	}
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var tag pgconn.CommandTag
		var err error
		if suspended {
			tag, err = tx.Exec(ctx, `UPDATE console_accounts SET suspended_at = now(), suspended_note = $2
				WHERE github_id = $1 AND suspended_at IS NULL`, githubID, note)
		} else {
			tag, err = tx.Exec(ctx, `UPDATE console_accounts SET suspended_at = NULL, suspended_note = ''
				WHERE github_id = $1 AND suspended_at IS NOT NULL`, githubID)
		}
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrReviewConflict
		}
		action := "unsuspend"
		if suspended {
			action = "suspend"
			if _, err := tx.Exec(ctx, `DELETE FROM console_sessions WHERE github_id = $1`, githubID); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `UPDATE st2_submissions SET status = 'changes_requested', review_note = $2,
				updated_at = now() WHERE owner_id = $1 AND status = 'pending' RETURNING id, slug`, githubID, note)
			if err != nil {
				return err
			}
			type bounced struct {
				ID   int64
				Slug string
			}
			items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[bounced])
			if err != nil {
				return err
			}
			for _, item := range items {
				if err := workflowAudit(ctx, tx, &item.ID, adminID, item.Slug, "changes_requested", note); err != nil {
					return err
				}
			}
		}
		return workflowAudit(ctx, tx, nil, adminID, "", action, fmt.Sprintf("github:%d %s", githubID, note))
	})
}

// SetAdmin grants or revokes admin rights. Only the owner calls it; the owner itself is not in the table.
func (d *DB) SetAdmin(ctx context.Context, ownerID, githubID int64, admin bool, note string) error {
	note = strings.TrimSpace(note)
	if githubID == ownerID || note == "" || len(note) > 2000 {
		return fmt.Errorf("%w: give a note; the owner is always an admin", ErrReviewInvalid)
	}
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var suspended bool
		err := tx.QueryRow(ctx, `SELECT suspended_at IS NOT NULL FROM console_accounts WHERE github_id = $1 FOR UPDATE`,
			githubID).Scan(&suspended)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReviewNotFound
		}
		if err != nil {
			return err
		}
		var tag pgconn.CommandTag
		action := "revoke-admin"
		if admin {
			if suspended {
				return fmt.Errorf("%w: unsuspend the account first", ErrReviewInvalid)
			}
			action = "grant-admin"
			tag, err = tx.Exec(ctx, `INSERT INTO console_admins (github_id, granted_by) VALUES ($1, $2)
				ON CONFLICT (github_id) DO NOTHING`, githubID, ownerID)
		} else {
			tag, err = tx.Exec(ctx, `DELETE FROM console_admins WHERE github_id = $1`, githubID)
		}
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w: nothing to change", ErrReviewConflict)
		}
		return workflowAudit(ctx, tx, nil, ownerID, "", action, fmt.Sprintf("github:%d %s", githubID, note))
	})
}
