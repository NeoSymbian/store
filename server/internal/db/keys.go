// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/NeoSymbian/store/server/internal/npk"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	uidBlock         = 0x100
	maxActiveKeys    = 10
	uidLock          = stagingLock + 1
	maxBlocksPerUser = 16
)

// DevKey is a developer's registered .npk signing key.
type DevKey struct {
	ID        int64
	PubKey    string
	Label     string
	CreatedAt time.Time
	RevokedAt *time.Time
	LinkID    *int64 // a CI key's repo link (NS19)
}

// UIDRange is a block of store-assigned UIDs.
type UIDRange struct{ First, Last uint32 }

func (r UIDRange) String() string { return fmt.Sprintf("0x%08X–0x%08X", r.First, r.Last) }

// ParsePublicKey accepts an Ed25519 public key as 64 hex digits or standard/URL base64.
func ParsePublicKey(text string) ([]byte, error) {
	text = strings.TrimSpace(text)
	if key, err := hex.DecodeString(text); err == nil && len(key) == ed25519.PublicKeySize {
		return key, nil
	}
	for _, decode := range []func(string) ([]byte, error){base64.StdEncoding.DecodeString, base64.RawURLEncoding.DecodeString} {
		if key, err := decode(text); err == nil && len(key) == ed25519.PublicKeySize {
			return key, nil
		}
	}
	return nil, fmt.Errorf("%w: give the Ed25519 public key as 64 hex digits or base64", ErrReviewInvalid)
}

// AddKey registers a signing key for a developer.
func (d *DB) AddKey(ctx context.Context, githubID int64, pub []byte, label string) error {
	return d.addKey(ctx, githubID, pub, label, nil)
}

// addKey registers a developer key, or with a link a CI key that signs only that link's apps (NS19).
func (d *DB) addKey(ctx context.Context, githubID int64, pub []byte, label string, link *int64) error {
	label = strings.TrimSpace(label)
	if githubID <= 0 || len(pub) != ed25519.PublicKeySize || label == "" || len(label) > 64 || strings.ContainsRune(label, 0) {
		return fmt.Errorf("%w: a key and a label of at most 64 bytes are required", ErrReviewInvalid)
	}
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if err := workflowLock(ctx, tx, uidLock); err != nil {
			return err
		}
		// CI keys don't count: a link has at most one (NS19)
		var active int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM developer_keys WHERE revoked_at IS NULL
			AND CASE WHEN $2::bigint IS NULL THEN github_id = $1 AND kind = 'dev' ELSE link_id = $2 END`,
			githubID, link).Scan(&active); err != nil {
			return err
		}
		if link != nil && active > 0 {
			return fmt.Errorf("%w: the link has an active CI key; revoke it first", ErrReviewConflict)
		}
		if active >= maxActiveKeys {
			return fmt.Errorf("%w: revoke a key before adding more than %d", ErrReviewQuota, maxActiveKeys)
		}
		_, err := tx.Exec(ctx, `INSERT INTO developer_keys (github_id, pubkey, label, kind, link_id)
			VALUES ($1, $2, $3, CASE WHEN $4::bigint IS NULL THEN 'dev' ELSE 'ci' END, $4)`, githubID, pub, label, link)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return fmt.Errorf("%w: this key is already registered", ErrReviewConflict)
		}
		if err != nil {
			return err
		}
		return workflowAudit(ctx, tx, nil, githubID, "", "add_key", hex.EncodeToString(pub))
	})
}

// RevokeKey revokes one of the developer's keys (admin: anyone's). Releases it signed stay published.
func (d *DB) RevokeKey(ctx context.Context, actor int64, admin bool, id int64) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var pub []byte
		err := tx.QueryRow(ctx, `UPDATE developer_keys SET revoked_at = now()
			WHERE id = $1 AND revoked_at IS NULL AND ($2 OR github_id = $3) RETURNING pubkey`, id, admin, actor).Scan(&pub)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReviewNotFound
		}
		if err != nil {
			return err
		}
		return workflowAudit(ctx, tx, nil, actor, "", "revoke_key", hex.EncodeToString(pub))
	})
}

// RevokeKeyByPub revokes a key by its public key (operator CLI).
func (d *DB) RevokeKeyByPub(ctx context.Context, pub []byte) error {
	tag, err := d.pool.Exec(ctx, `UPDATE developer_keys SET revoked_at = now() WHERE pubkey = $1 AND revoked_at IS NULL`, pub)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrReviewNotFound
	}
	return err
}

// Keys lists a developer's keys, newest first.
func (d *DB) Keys(ctx context.Context, githubID int64) ([]DevKey, error) {
	rows, err := d.pool.Query(ctx, `SELECT id, encode(pubkey, 'hex'), label, created_at, revoked_at, link_id
		FROM developer_keys WHERE github_id = $1 ORDER BY id DESC`, githubID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[DevKey])
}

// ReserveUIDs gives a developer their first block of UIDs, or with another = true (the admin) one more block.
func (d *DB) ReserveUIDs(ctx context.Context, githubID int64, another bool) (UIDRange, error) {
	var block UIDRange
	if githubID <= 0 {
		return block, ErrReviewInvalid
	}
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if err := workflowLock(ctx, tx, uidLock); err != nil {
			return err
		}
		var held int
		var first, last int64
		if err := tx.QueryRow(ctx, `SELECT count(*), COALESCE(min(first_uid), 0), COALESCE(min(last_uid), 0)
			FROM uid_ranges WHERE github_id = $1 AND first_uid >= $2`, githubID, int64(npk.FirstUID)).Scan(&held, &first, &last); err != nil {
			return err
		}
		if held > 0 && !another {
			block = UIDRange{uint32(first), uint32(last)}
			return nil
		}
		if held >= maxBlocksPerUser {
			return fmt.Errorf("%w: at most %d UID blocks per developer", ErrReviewQuota, maxBlocksPerUser)
		}
		var next int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(max(last_uid) + 1, $1) FROM uid_ranges WHERE first_uid >= $1`, int64(npk.FirstUID)).
			Scan(&next); err != nil {
			return err
		}
		if next+uidBlock-1 > int64(npk.LastUID) {
			return fmt.Errorf("%w: the store's UID block is used up", ErrReviewQuota)
		}
		block = UIDRange{uint32(next), uint32(next + uidBlock - 1)}
		if _, err := tx.Exec(ctx, `INSERT INTO uid_ranges (first_uid, last_uid, github_id) VALUES ($1, $2, $3)`,
			int64(block.First), int64(block.Last), githubID); err != nil {
			return err
		}
		return workflowAudit(ctx, tx, nil, githubID, "", "reserve_uids", block.String())
	})
	return block, err
}

// GrantSystemUIDs gives NeoSymbian's own UID block (0xE0000000-0xE0FFFFFF, NS18) to the system developer: the account
// that publishes the ROM apps' updates. The block has one holder; granting it again to the same account is a no-op.
func (d *DB) GrantSystemUIDs(ctx context.Context, githubID int64) error {
	if githubID <= 0 {
		return ErrReviewInvalid
	}
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if err := workflowLock(ctx, tx, uidLock); err != nil {
			return err
		}
		var holder int64
		err := tx.QueryRow(ctx, `SELECT github_id FROM uid_ranges WHERE first_uid = $1`, int64(npk.SystemFirstUID)).Scan(&holder)
		switch {
		case err == nil && holder == githubID:
			return nil
		case err == nil:
			return fmt.Errorf("%w: the system block belongs to GitHub account %d", ErrReviewConflict, holder)
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		block := UIDRange{npk.SystemFirstUID, npk.SystemLastUID}
		if _, err := tx.Exec(ctx, `INSERT INTO uid_ranges (first_uid, last_uid, github_id) VALUES ($1, $2, $3)`,
			int64(block.First), int64(block.Last), githubID); err != nil {
			return err
		}
		return workflowAudit(ctx, tx, nil, githubID, "", "grant_system_uids", block.String())
	})
}

// SystemDeveloper is the account holding the system block, or 0.
func (d *DB) SystemDeveloper(ctx context.Context) (int64, error) {
	var holder int64
	err := d.pool.QueryRow(ctx, `SELECT github_id FROM uid_ranges WHERE first_uid = $1`, int64(npk.SystemFirstUID)).Scan(&holder)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return holder, err
}

// UIDRanges lists a developer's UID blocks.
func (d *DB) UIDRanges(ctx context.Context, githubID int64) ([]UIDRange, error) {
	rows, err := d.pool.Query(ctx, `SELECT first_uid, last_uid FROM uid_ranges WHERE github_id = $1 ORDER BY first_uid`, githubID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (UIDRange, error) {
		var first, last int64
		err := row.Scan(&first, &last)
		return UIDRange{uint32(first), uint32(last)}, err
	})
}
