// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/jackc/pgx/v5"
)

// UploadDomain prefixes what a build signs to upload a release without the console (NS18).
const UploadDomain = "neostore-upload-v1\x00"

// UploadWindow is how far an upload's timestamp may be from the server's clock.
const UploadWindow = 5 * time.Minute

// UploadMessage is the signed message: UploadDomain ‖ sha256(package) ‖ channel ‖ ts (8 bytes, big-endian seconds).
func UploadMessage(sha [32]byte, channel string, ts int64) []byte {
	msg := append([]byte(UploadDomain), sha[:]...)
	msg = append(msg, channel...)
	return binary.BigEndian.AppendUint64(msg, uint64(ts))
}

// MachineResult says where an uploaded release went.
type MachineResult struct {
	App        string `json:"app"`
	Submission int64  `json:"submission"`
	Version    string `json:"version"`
	Code       uint64 `json:"code"`
	Status     string `json:"status"` // approved | pending
}

// MachineRelease publishes an .npk sent by a build (`neo publish`), for the Dev channel. The package's own signing key
// signs the upload, so a build needs no console session. The listing must already exist (its first release goes
// through the console). The system developer's releases are approved at once; everyone else's wait for review.
func (w *Workflow) MachineRelease(ctx context.Context, body io.Reader, channel string, ts int64, sig []byte, now time.Time) (MachineResult, error) {
	var result MachineResult
	if channel != catalog.ChannelDev {
		return result, fmt.Errorf("%w: builds publish to the dev channel; promote to stable in the console", ErrReviewInvalid)
	}
	if t := time.Unix(ts, 0); t.Before(now.Add(-UploadWindow)) || t.After(now.Add(UploadWindow)) {
		return result, fmt.Errorf("%w: the upload timestamp is more than %s from the server's clock", ErrReviewInvalid, UploadWindow)
	}
	if err := acquireUpload(ctx, w.uploads); err != nil {
		return result, err
	}
	defer func() { <-w.uploads }()
	var stepErr error
	err := catalog.WithPreparedPackage(body, "upload.npk", func(release catalog.PreparedRelease, original io.Reader) error {
		result, stepErr = w.machineRelease(ctx, release, original, channel, ts, sig)
		return stepErr
	})
	if stepErr != nil {
		return result, stepErr
	}
	if err != nil {
		return result, fmt.Errorf("%w: %w", ErrReviewInvalid, err)
	}
	return result, nil
}

func (w *Workflow) machineRelease(ctx context.Context, release catalog.PreparedRelease, original io.Reader, channel string, ts int64, sig []byte) (MachineResult, error) {
	result := MachineResult{Code: release.Code,
		Version: fmt.Sprintf("%d.%d.%d", release.Version[0], release.Version[1], release.Version[2])}
	if release.Format != "npk" {
		return result, fmt.Errorf("%w: builds upload .npk packages only", ErrReviewInvalid)
	}
	pub, err1 := hex.DecodeString(release.SignerKey)
	sum, err2 := hex.DecodeString(release.SHA256)
	if err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || len(sum) != 32 ||
		!ed25519.Verify(pub, UploadMessage([32]byte(sum), channel, ts), sig) {
		return result, fmt.Errorf("%w: the upload signature does not match the package's signing key", ErrReviewInvalid)
	}
	var owner int64
	var login, licence string
	err := pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		var err error
		if _, owner, err = npkSigner(ctx, tx, release); err != nil {
			return fmt.Errorf("%w: %w", ErrReviewInvalid, err)
		}
		var suspended bool
		err = tx.QueryRow(ctx, `SELECT github_login, suspended_at IS NOT NULL FROM console_accounts WHERE github_id = $1`, owner).
			Scan(&login, &suspended)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && suspended {
			return fmt.Errorf("%w: the signing key's account is suspended or has never signed in", ErrReviewInvalid)
		}
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT a.id, a.licence FROM apps a
			JOIN st2_app_owners o ON o.app_id = a.id AND o.developer_id = a.developer_id
			WHERE a.app_key = $1 AND o.github_id = $2`, release.Key, owner).Scan(&result.App, &licence)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: no listing of yours has the app key %q; publish its first release from the console",
				ErrReviewNotFound, release.Key)
		}
		return err
	})
	if err != nil {
		return result, err
	}
	system, err := w.db.SystemDeveloper(ctx)
	if err != nil {
		return result, err
	}

	id, err := w.CreateDraft(ctx, owner, login, result.App)
	if err != nil {
		return result, err
	}
	result.Submission = id
	release.Channel = channel
	release.Input = catalog.ReleaseInput{Source: "neo publish (signed upload)", Licence: licence}
	release.Proof = []byte{} // NS12 proofs are for SIS; the column is NOT NULL
	if release.Input.Licence == "" {
		release.Input.Licence = "see the listing"
	}
	if err := w.attach(ctx, owner, id, "package", release.Media(), original, &release); err != nil {
		return result, w.discardAfter(ctx, owner, id, err)
	}
	if err := w.submit(ctx, owner, id, owner != system); err != nil {
		return result, w.discardAfter(ctx, owner, id, err)
	}
	result.Status = "pending"
	if owner == system {
		note := "Automatic: a system developer release on the Dev channel (NS18)."
		if err := w.Decide(ctx, owner, login, id, "approve", note, catalog.SystemCapabilities(release.Capabilities)); err != nil {
			return result, err
		}
		result.Status = "approved"
	}
	return result, nil
}

// discardAfter drops a draft that a failed upload left behind, so it doesn't count against the draft quota.
func (w *Workflow) discardAfter(ctx context.Context, owner, id int64, cause error) error {
	if err := w.Discard(ctx, owner, id); err != nil && !errors.Is(err, ErrReviewConflict) {
		return errors.Join(cause, err)
	}
	return cause
}

// Promote moves an approved Dev release to Stable (NS18; the store owner's, from the console).
func (w *Workflow) Promote(ctx context.Context, ownerID int64, appID, abi string, code uint64) error {
	if ownerID <= 0 || !validReviewSlug(appID) || code == 0 {
		return ErrReviewInvalid
	}
	return pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE releases SET channel = 'stable'
			WHERE app_id = $1 AND abi = $2 AND code = $3 AND status = 'approved' AND channel = 'dev'`, appID, abi, int64(code))
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("%w: no approved Dev release %d of %s", ErrReviewNotFound, code, appID)
		}
		return workflowAudit(ctx, tx, nil, ownerID, appID, "promote", fmt.Sprintf("%s %d", abi, code))
	})
}

// DevRelease is an approved Dev release newer than the app's newest Stable one, for the console's Promote list.
type DevRelease struct {
	App, ABI, Version string
	Code              uint64
	Approved          time.Time
}

// DevReleases lists the Dev releases waiting for promotion, newest first.
func (w *Workflow) DevReleases(ctx context.Context) ([]DevRelease, error) {
	rows, err := w.db.pool.Query(ctx, `SELECT r.app_id, r.abi, format('%s.%s.%s', r.major, r.minor, r.build), r.code, r.created_at
		FROM releases r
		WHERE r.status = 'approved' AND r.channel = 'dev' AND r.code > COALESCE((SELECT max(s.code) FROM releases s
			WHERE s.app_id = r.app_id AND s.abi = r.abi AND s.status = 'approved' AND s.channel = 'stable'), 0)
		ORDER BY r.created_at DESC LIMIT $1`, historySize)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[DevRelease])
}
