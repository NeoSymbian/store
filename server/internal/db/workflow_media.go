// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/jackc/pgx/v5"
)

const (
	accountStageBytes = 256 << 20
	globalStageBytes  = 2 << 30
	proofBytes        = 1 << 20
)

var screenshotSlots = [...]string{
	"screenshot-1", "screenshot-2", "screenshot-3", "screenshot-4",
	"screenshot-5", "screenshot-6", "screenshot-7", "screenshot-8",
}

func mediaSlot(slot string) bool {
	if slot == "icon" || slot == "banner" {
		return true
	}
	for _, s := range screenshotSlots {
		if slot == s {
			return true
		}
	}
	return false
}

func (w *Workflow) writable(ctx context.Context, owner, id int64) error {
	var status string
	err := w.db.pool.QueryRow(ctx, "SELECT status FROM st2_submissions WHERE id = $1 AND owner_id = $2 AND status <> 'discarded'", id, owner).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrReviewNotFound
	}
	if err == nil && status != "draft" {
		return ErrReviewConflict
	}
	return err
}

func acquireUpload(ctx context.Context, semaphore chan struct{}) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case semaphore <- struct{}{}:
		return nil
	default:
		return fmt.Errorf("%w: retry when another upload finishes", ErrReviewQuota)
	}
}

func (w *Workflow) UploadMedia(ctx context.Context, githubID, id int64, slot string, source io.Reader) error {
	if !mediaSlot(slot) {
		return ErrReviewInvalid
	}
	if err := w.writable(ctx, githubID, id); err != nil {
		return err
	}
	if err := acquireUpload(ctx, w.artwork); err != nil {
		return err
	}
	defer func() { <-w.artwork }()
	data, err := io.ReadAll(io.LimitReader(source, catalog.MaxImageBytes+1))
	if err != nil {
		return err
	}
	media, err := catalog.InspectArtwork(data)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrReviewInvalid, err)
	}
	if slot == "icon" && (media.Width != 512 || media.Height != 512) {
		return fmt.Errorf("%w: the icon must be 512×512", ErrReviewInvalid)
	}
	if slot == "banner" && (media.Width != 1080 || media.Height != 480) {
		return fmt.Errorf("%w: the banner must be 1080×480", ErrReviewInvalid)
	}
	return w.attach(ctx, githubID, id, slot, media, bytes.NewReader(data), nil)
}

func (w *Workflow) RemoveMedia(ctx context.Context, githubID, id int64, slot string) error {
	if !mediaSlot(slot) {
		return ErrReviewInvalid
	}
	return pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		item, err := lockDraft(ctx, tx, githubID, id)
		if err != nil {
			return err
		}
		delete(item.payload.Objects, slot)
		return setPayload(ctx, tx, item)
	})
}

// UploadPackage stages a .sis, .sisx or .npk release. A classic package needs a redistribution proof (NS12); an .npk
// must be signed by one of the uploader's registered keys and use their UIDs.
func (w *Workflow) UploadPackage(ctx context.Context, githubID, id int64, filename string, source io.Reader, input SISInput) error {
	npkUpload := strings.EqualFold(filepath.Ext(filename), ".npk")
	if strings.TrimSpace(input.Source) == "" || len(input.Source) > 2048 ||
		strings.TrimSpace(input.Licence) == "" || len(input.Licence) > 256 ||
		len(input.Notes) > 256<<10 || len(input.Proof) > proofBytes ||
		(!npkUpload && len(bytes.TrimSpace(input.Proof)) == 0) ||
		strings.ContainsRune(input.Source+input.Licence+input.Notes, 0) {
		return fmt.Errorf("%w: provenance, licence, and (for SIS) proof are required within the size limits", ErrReviewInvalid)
	}
	if err := w.writable(ctx, githubID, id); err != nil {
		return err
	}
	if err := acquireUpload(ctx, w.uploads); err != nil {
		return err
	}
	defer func() { <-w.uploads }()
	var attachErr error
	err := catalog.WithPreparedPackage(source, filename, func(release catalog.PreparedRelease, original io.Reader) error {
		release.Input = catalog.ReleaseInput{Source: input.Source, Licence: input.Licence, Notes: input.Notes}
		release.Proof = input.Proof
		if release.Format == "npk" {
			if attachErr = w.checkSigner(ctx, githubID, release); attachErr != nil {
				return attachErr
			}
		}
		attachErr = w.attach(ctx, githubID, id, "package", release.Media(), original, &release)
		return attachErr
	})
	if attachErr != nil {
		return attachErr
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrReviewInvalid, err)
	}
	return nil
}

// checkSigner refuses an .npk whose signing key or UIDs do not belong to the uploader.
func (w *Workflow) checkSigner(ctx context.Context, githubID int64, release catalog.PreparedRelease) error {
	return pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		keyID, owner, err := npkSigner(ctx, tx, release)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrReviewInvalid, err)
		}
		if owner != githubID {
			return fmt.Errorf("%w: the package is signed by another developer's key", ErrReviewInvalid)
		}
		return refuseCIKey(ctx, tx, keyID)
	})
}

func stagedKey(owner int64, sha string) string { return fmt.Sprintf("st2/%d/%s", owner, sha) }

func (w *Workflow) attach(ctx context.Context, owner, id int64, slot string, media catalog.Media, original io.Reader, release *catalog.PreparedRelease) error {
	if err := w.storage.EnsureBucket(ctx); err != nil {
		return err
	}
	if err := w.reserveStaged(ctx, owner, id, media); err != nil {
		return err
	}
	return pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		if err := workflowLock(ctx, tx, stagingLock); err != nil {
			return err
		}
		item, err := lockDraft(ctx, tx, owner, id)
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE st2_staged_blobs SET ready = true, touched_at = now() WHERE owner_id = $1 AND sha256 = $2`, owner, media.SHA256)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("%w: staging reservation expired; retry the upload", ErrReviewConflict)
		}
		if err := w.storage.PutStaged(ctx, stagedKey(owner, media.SHA256), media, original); err != nil {
			return fmt.Errorf("store private attachment: %w", err)
		}
		if item.payload.Objects == nil {
			item.payload.Objects = map[string]attachment{}
		}
		if release != nil {
			platform := "s60"
			if release.Format == "npk" {
				platform = "neo"
			}
			// A new listing takes the platform of its package; a published one keeps its own.
			if item.base != "" && item.payload.Listing.Platform != platform {
				return fmt.Errorf("%w: this listing is %s and takes %s packages", ErrReviewInvalid,
					item.payload.Listing.Platform, map[string]string{"s60": "SIS", "neo": ".npk"}[item.payload.Listing.Platform])
			}
			item.payload.Listing.Platform = platform
			item.payload.Release = release
		}
		item.payload.Objects[slot] = attachment{Media: media, Staged: true}
		return setPayload(ctx, tx, item)
	})
}

// Commit the size reservation before writing to object storage. If the S3
// write succeeds but the attachment transaction is canceled, the object is
// still bounded by the quotas and can be reclaimed by Prune.
func (w *Workflow) reserveStaged(ctx context.Context, owner, id int64, media catalog.Media) error {
	return pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		if err := workflowLock(ctx, tx, stagingLock); err != nil {
			return err
		}
		if _, err := lockDraft(ctx, tx, owner, id); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE st2_staged_blobs SET touched_at = now() WHERE owner_id = $1 AND sha256 = $2`, owner, media.SHA256)
		if err != nil || tag.RowsAffected() == 1 {
			return err
		}
		var account, global int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(sum(size) FILTER (WHERE owner_id = $1), 0), COALESCE(sum(size), 0)
			FROM st2_staged_blobs`, owner).Scan(&account, &global); err != nil {
			return err
		}
		if account+media.Size > accountStageBytes || global+media.Size > globalStageBytes {
			return ErrReviewQuota
		}
		_, err = tx.Exec(ctx, `INSERT INTO st2_staged_blobs (owner_id, sha256, size) VALUES ($1, $2, $3)`, owner, media.SHA256, media.Size)
		return err
	})
}

func (w *Workflow) OpenMedia(ctx context.Context, githubID int64, admin bool, id int64, slot string) (io.ReadCloser, catalog.Media, error) {
	if !mediaSlot(slot) {
		return nil, catalog.Media{}, ErrReviewNotFound
	}
	item, err := w.get(ctx, githubID, admin, id)
	if err != nil {
		return nil, catalog.Media{}, err
	}
	object, exists := item.payload.Objects[slot]
	if !exists {
		return nil, catalog.Media{}, ErrReviewNotFound
	}

	key := object.Media.SHA256
	if object.Staged && item.Status != "approved" {
		var present bool
		if err := w.db.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM st2_staged_blobs WHERE owner_id = $1 AND sha256 = $2 AND ready)`, item.OwnerID, key).
			Scan(&present); err != nil {
			return nil, catalog.Media{}, err
		}
		if !present {
			return nil, catalog.Media{}, ErrReviewNotFound
		}
		key = stagedKey(item.OwnerID, key)
	}
	reader, err := w.storage.Get(ctx, key)
	return reader, object.Media, err
}

func verifyAttachments(ctx context.Context, tx pgx.Tx, item workflowRow) error {
	for _, object := range item.payload.Objects {
		if !object.Staged {
			continue
		}
		var present bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM st2_staged_blobs WHERE owner_id = $1 AND sha256 = $2 AND ready)`,
			item.OwnerID, object.Media.SHA256).Scan(&present); err != nil {
			return err
		}
		if !present {
			return fmt.Errorf("%w: staged attachments expired; start a new draft", ErrReviewConflict)
		}
	}
	return nil
}

// Prune reclaims abandoned uploads without touching public content-addressed
// paths. Pending revisions are retained until review.
func (w *Workflow) Prune(ctx context.Context) error {
	return pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		if err := workflowLock(ctx, tx, stagingLock); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE st2_submissions SET status = 'discarded', payload = '{}', updated_at = now()
			WHERE id IN (SELECT id FROM st2_submissions WHERE status = 'draft' AND updated_at < now() - interval '30 days'
				ORDER BY updated_at LIMIT 50 FOR UPDATE SKIP LOCKED)`); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `
			SELECT b.owner_id, b.sha256 FROM st2_staged_blobs b
			WHERE b.touched_at < now() - interval '5 minutes' AND NOT EXISTS (
				SELECT 1 FROM st2_submissions s
				CROSS JOIN LATERAL jsonb_each(s.payload->'Objects') o
				WHERE s.owner_id = b.owner_id AND (s.status IN ('draft','pending') OR
				  (s.status IN ('rejected','changes_requested') AND s.updated_at >= now() - interval '30 days'))
				AND o.value->'Media'->>'sha256' = b.sha256 AND o.value->'Staged' = 'true'::jsonb
			) ORDER BY b.touched_at LIMIT 50`)
		if err != nil {
			return err
		}
		type expired struct {
			Owner int64
			SHA   string
		}
		items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[expired])
		if err != nil {
			return err
		}
		for _, item := range items {
			if err := w.storage.RemoveStaged(ctx, stagedKey(item.Owner, item.SHA)); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "DELETE FROM st2_staged_blobs WHERE owner_id = $1 AND sha256 = $2", item.Owner, item.SHA); err != nil {
				return err
			}
		}
		return nil
	})
}
