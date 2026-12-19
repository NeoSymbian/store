// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/jackc/pgx/v5"
)

const reviewPageSize = 20

// Rate stores a verified device rating: one per device key and app, replaced by a newer one (NS03). A hidden rating
// stays hidden.
func (d *DB) Rate(ctx context.Context, r catalog.Rating) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if err := listedApp(ctx, tx, r.AppID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO ratings (app_id, pubkey, stars, body, version, ts, signature)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (app_id, pubkey) DO UPDATE SET stars = EXCLUDED.stars, body = EXCLUDED.body,
			version = EXCLUDED.version, ts = EXCLUDED.ts, signature = EXCLUDED.signature, updated_at = now()
			WHERE ratings.ts < EXCLUDED.ts`,
			r.AppID, r.PubKey, r.Stars, r.Text, r.Version, r.TS, r.Sig)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return catalog.ErrStale
		}
		return nil
	})
}

func listedApp(ctx context.Context, tx pgx.Tx, id string) error {
	var listed bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM apps WHERE id = $1 AND status = 'listed')`, id).Scan(&listed); err != nil {
		return err
	}
	if !listed {
		return catalog.ErrNotFound
	}
	return nil
}

// Report records a device's report on a visible review, once per reporting device.
func (d *DB) Report(ctx context.Context, appID string, reviewed, reporter []byte, reason string) error {
	tag, err := d.pool.Exec(ctx, `INSERT INTO rating_reports (app_id, pubkey, reporter, reason)
		SELECT r.app_id, r.pubkey, $3, $4 FROM ratings r JOIN apps a ON a.id = r.app_id
		WHERE r.app_id = $1 AND r.pubkey = $2 AND NOT r.hidden AND a.status = 'listed'
		ON CONFLICT DO NOTHING`, appID, reviewed, reporter, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// Either no such visible review, or this device reported it already: both look the same to the phone.
		var exists bool
		if err := d.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM rating_reports
			WHERE app_id = $1 AND pubkey = $2 AND reporter = $3)`, appID, reviewed, reporter).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return catalog.ErrNotFound
		}
	}
	return nil
}

type reviewCursor struct {
	stars   int
	updated time.Time
	key     []byte
}

func (c reviewCursor) encode() string {
	return base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, "%d:%d:%x", c.stars, c.updated.UnixMicro(), c.key))
}

func decodeCursor(s string) (reviewCursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	parts := strings.Split(string(raw), ":")
	if err != nil || len(parts) != 3 {
		return reviewCursor{}, catalog.ErrBadCursor
	}
	stars, err1 := strconv.Atoi(parts[0])
	micros, err2 := strconv.ParseInt(parts[1], 10, 64)
	key, err3 := hex.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || len(key) != 32 {
		return reviewCursor{}, catalog.ErrBadCursor
	}
	return reviewCursor{stars, time.UnixMicro(micros), key}, nil
}

// Reviews pages through an app's visible reviews with text. sort is new, high or low.
func (d *DB) Reviews(ctx context.Context, appID, sort, cursor string) (catalog.ReviewPage, error) {
	page := catalog.ReviewPage{Reviews: []catalog.Review{}}
	order, after := `r.updated_at DESC, r.pubkey DESC`, `(r.updated_at, r.pubkey) < ($3, $4)`
	switch sort {
	case "", "new":
	case "high":
		order = `r.stars DESC, ` + order
		after = `(r.stars < $2 OR (r.stars = $2 AND ` + after + `))`
	case "low":
		order = `r.stars ASC, ` + order
		after = `(r.stars > $2 OR (r.stars = $2 AND ` + after + `))`
	default:
		return page, catalog.ErrBadCursor
	}
	var c reviewCursor
	if cursor != "" {
		var err error
		if c, err = decodeCursor(cursor); err != nil {
			return page, err
		}
	} else {
		after = `$2::int IS NULL AND $3::timestamptz IS NULL AND $4::bytea IS NULL`
	}
	err := pgx.BeginTxFunc(ctx, d.pool, readSnapshot, func(tx pgx.Tx) error {
		if err := listedApp(ctx, tx, appID); err != nil {
			return err
		}
		var stars, updated, key any
		if cursor != "" {
			stars, updated, key = c.stars, c.updated, c.key
		}
		rows, err := tx.Query(ctx, `SELECT r.pubkey, r.stars, r.body, r.version, r.updated_at FROM ratings r
			WHERE r.app_id = $1 AND NOT r.hidden AND r.body <> '' AND `+after+`
			ORDER BY `+order+` LIMIT `+strconv.Itoa(reviewPageSize+1), appID, stars, updated, key)
		if err != nil {
			return err
		}
		page.Reviews, err = pgx.CollectRows(rows, scanReview)
		if err != nil {
			return err
		}
		if len(page.Reviews) > reviewPageSize {
			page.Reviews = page.Reviews[:reviewPageSize]
			lastShown := page.Reviews[reviewPageSize-1]
			k, _ := hex.DecodeString(lastShown.Key)
			at, _ := time.Parse(time.RFC3339Nano, lastShown.Updated)
			page.Next = reviewCursor{lastShown.Stars, at, k}.encode()
		}
		return nil
	})
	return page, err
}

// scanReview reads (pubkey, stars, body, version, updated_at).
func scanReview(row pgx.CollectableRow) (catalog.Review, error) {
	var rv catalog.Review
	var key []byte
	var at time.Time
	if err := row.Scan(&key, &rv.Stars, &rv.Text, &rv.Version, &at); err != nil {
		return rv, err
	}
	rv.Key = hex.EncodeToString(key)
	rv.Device = strings.ToUpper(rv.Key[:4])
	rv.Updated = at.UTC().Format(time.RFC3339Nano)
	return rv, nil
}

// histogram counts visible ratings by stars: index 0 is one star.
func histogram(ctx context.Context, tx pgx.Tx, appID string) ([]int, error) {
	counts := []int{0, 0, 0, 0, 0}
	rows, err := tx.Query(ctx, `SELECT stars, count(*) FROM ratings WHERE app_id = $1 AND NOT hidden GROUP BY stars`, appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var stars, n int
		if err := rows.Scan(&stars, &n); err != nil {
			return nil, err
		}
		counts[stars-1] = n
	}
	return counts, rows.Err()
}

func topReviews(ctx context.Context, tx pgx.Tx, appID string) ([]catalog.Review, error) {
	rows, err := tx.Query(ctx, `SELECT pubkey, stars, body, version, updated_at FROM ratings
		WHERE app_id = $1 AND NOT hidden AND body <> '' ORDER BY updated_at DESC, pubkey DESC LIMIT 3`, appID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanReview)
}

// Reports lists reviews with open reports, then hidden reviews, for the admin queue.
func (d *DB) Reports(ctx context.Context) ([]catalog.Report, error) {
	rows, err := d.pool.Query(ctx, `SELECT r.app_id, r.pubkey, r.stars, r.body, r.hidden,
		count(p.reporter) FILTER (WHERE NOT p.resolved),
		COALESCE(array_agg(p.reason) FILTER (WHERE NOT p.resolved AND p.reason <> ''), '{}')
		FROM ratings r LEFT JOIN rating_reports p ON p.app_id = r.app_id AND p.pubkey = r.pubkey
		GROUP BY r.app_id, r.pubkey
		HAVING count(p.reporter) FILTER (WHERE NOT p.resolved) > 0 OR r.hidden
		ORDER BY r.hidden, count(p.reporter) FILTER (WHERE NOT p.resolved) DESC, r.app_id, r.pubkey
		LIMIT 200`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (catalog.Report, error) {
		var r catalog.Report
		var key []byte
		err := row.Scan(&r.AppID, &key, &r.Stars, &r.Text, &r.Hidden, &r.Reports, &r.Reasons)
		r.Key = hex.EncodeToString(key)
		return r, err
	})
}

// SetRatingHidden hides or shows a review, resolves its reports and records the decision.
func (d *DB) SetRatingHidden(ctx context.Context, adminID int64, appID string, key []byte, hidden bool) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE ratings SET hidden = $3 WHERE app_id = $1 AND pubkey = $2`, appID, key, hidden)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return catalog.ErrNotFound
		}
		if _, err := tx.Exec(ctx, `UPDATE rating_reports SET resolved = true WHERE app_id = $1 AND pubkey = $2`,
			appID, key); err != nil {
			return err
		}
		action := "show_rating"
		if hidden {
			action = "hide_rating"
		}
		return workflowAudit(ctx, tx, nil, adminID, appID, action, hex.EncodeToString(key))
	})
}

// Updates returns, for each installed (uid, code), the newest approved release with a greater code that this ABI and
// device can run, on the target's channel and for t.Tests also their Dev releases (ST19).
func (d *DB) Updates(ctx context.Context, t catalog.Target, installed []catalog.Installed) ([]catalog.Update, error) {
	updates := []catalog.Update{}
	if len(installed) == 0 {
		return updates, nil
	}
	codes := make(map[uint32]uint64, len(installed))
	uids := make([]int64, 0, len(installed))
	for _, item := range installed {
		if _, seen := codes[item.UID]; !seen {
			uids = append(uids, int64(item.UID))
		}
		codes[item.UID] = max(codes[item.UID], item.Code)
	}
	rows, err := d.pool.Query(ctx, `SELECT DISTINCT ON (a.id) a.id, r.id, a.package_uid, r.code,
		format('%s.%s.%s', r.major, r.minor, r.build), r.format, r.sha256, r.notes, r.licence, a.package_vendor,
		b.size, r.requested_caps, r.approved_system_caps, r.abi, r.devices, r.approval_payload, r.approval_signature,
		r.channel, COALESCE(array_to_string(r.min_protocol, '.'), '')
		FROM releases r JOIN apps a ON a.id = r.app_id JOIN package_blobs b ON b.sha256 = r.sha256
		WHERE a.status = 'listed' AND r.status = 'approved' AND a.package_uid = ANY ($1) AND r.abi = $2
		  AND ($3 = '' OR cardinality(r.devices) = 0 OR $3 = ANY (r.devices))
		  AND (r.channel = 'stable' OR dev_visible(a.id, $4, $6))
		  AND ($5::integer[] IS NULL OR r.min_protocol IS NULL OR r.min_protocol <= $5)
		ORDER BY a.id, r.code DESC`, uids, t.ABI, t.Device, channel(t.Channel), t.Protocol, tests(t.Tests))
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (catalog.Update, error) {
		var u catalog.Update
		err := row.Scan(&u.AppID, &u.ID, &u.UID, &u.Code, &u.Version, &u.Format, &u.SHA256, &u.Notes, &u.Licence,
			&u.Vendor, &u.Size, &u.Capabilities, &u.SystemCaps, &u.ABI, &u.Devices, &u.Approval.Payload, &u.Approval.Signature,
			&u.Channel, &u.Protocol)
		u.Download = "/dl/" + u.SHA256
		return u, err
	})
	if err != nil {
		return nil, err
	}
	for _, u := range all {
		if u.Code > codes[u.UID] {
			updates = append(updates, u)
		}
	}
	return updates, nil
}
