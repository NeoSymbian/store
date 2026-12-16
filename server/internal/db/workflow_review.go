// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/jackc/pgx/v5"
)

func (p reviewPayload) publicationListing() catalog.Listing {
	listing := p.Listing
	listing.Icon, listing.Banner, listing.Screenshots = "", "", nil
	if _, ok := p.Objects["icon"]; ok {
		listing.Icon = "icon"
	}
	if _, ok := p.Objects["banner"]; ok {
		listing.Banner = "banner"
	}
	for _, slot := range screenshotSlots {
		if _, ok := p.Objects[slot]; ok {
			listing.Screenshots = append(listing.Screenshots, slot)
		}
	}
	return listing
}

func validateReview(ctx context.Context, tx pgx.Tx, item workflowRow) error {
	base, err := currentWorkflowBase(ctx, tx, item.Slug, item.OwnerID)
	if errors.Is(err, ErrReviewNotFound) {
		return ErrReviewConflict
	}
	if err != nil {
		return err
	}
	if base.revision != item.base {
		return ErrReviewConflict
	}
	listing := item.payload.publicationListing()
	if err := catalog.ValidateListing(listing); err != nil {
		return fmt.Errorf("%w: %s", ErrReviewInvalid, err)
	}
	if len(listing.Screenshots) == 1 && base.revision == "" {
		return fmt.Errorf("%w: provide at least two screenshots if adding them to a new listing", ErrReviewInvalid)
	}
	var categoryExists bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM categories WHERE id = $1 AND kind = $2)",
		listing.Category, listing.Kind).Scan(&categoryExists); err != nil {
		return err
	}
	if !categoryExists {
		return fmt.Errorf("%w: select an existing category matching the app or game", ErrReviewInvalid)
	}

	if item.Release == nil && base.status != "listed" {
		return fmt.Errorf("%w: first publication requires a valid package", ErrReviewInvalid)
	}
	if item.Release != nil {
		release := item.Release
		if base.uid != nil && (*base.uid != release.UID || *base.vendor != release.Vendor) {
			return fmt.Errorf("%w: the package must keep the app UID and vendor", ErrReviewInvalid)
		}
		if base.revision != "" && base.platform != listing.Platform {
			return fmt.Errorf("%w: the package format must match the listing's platform", ErrReviewInvalid)
		}
		abi := release.ABI
		if abi == "" {
			abi = catalog.DefaultABI
		}
		var last [3]uint32
		var lastCode uint64
		err := tx.QueryRow(ctx, `SELECT major, minor, build, code FROM releases WHERE app_id = $1 AND abi = $2
			ORDER BY code DESC LIMIT 1`, item.Slug, abi).Scan(&last[0], &last[1], &last[2], &lastCode)
		switch {
		case err == nil:
			if slices.Compare(release.Version[:], last[:]) <= 0 {
				return fmt.Errorf("%w: the package version must increase", ErrReviewConflict)
			}
			if release.Format == "npk" && release.Code <= lastCode {
				return fmt.Errorf("%w: the manifest code must be greater than %d", ErrReviewConflict, lastCode)
			}
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		var uidTaken bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM apps WHERE package_uid = $1 AND id <> $2)",
			release.UID, item.Slug).Scan(&uidTaken); err != nil {
			return err
		}
		if uidTaken {
			return fmt.Errorf("%w: the package UID belongs to another listing", ErrReviewConflict)
		}
		if release.Format == "npk" {
			_, owner, err := npkSigner(ctx, tx, *release)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrReviewInvalid, err)
			}
			if owner != item.OwnerID {
				return fmt.Errorf("%w: the package is signed by another developer's key", ErrReviewInvalid)
			}
			var keyTaken bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM apps WHERE app_key = $1 AND id <> $2)",
				release.Key, item.Slug).Scan(&keyTaken); err != nil {
				return err
			}
			if keyTaken {
				return fmt.Errorf("%w: the app key belongs to another listing", ErrReviewConflict)
			}
		}
	}
	return verifyAttachments(ctx, tx, item)
}

// Decide records the admin's decision. On approval, systemCaps are the requested system capabilities the admin grants
// (NS07); others are ignored.
func (w *Workflow) Decide(ctx context.Context, adminID int64, adminLogin string, id int64, decision, note string, systemCaps []string) error {
	note = strings.TrimSpace(note)
	if adminID <= 0 || strings.TrimSpace(adminLogin) == "" || len(adminLogin) > 100 ||
		len(note) > 8192 || strings.ContainsRune(note, 0) {
		return ErrReviewInvalid
	}
	var status string
	switch decision {
	case "approve":
		status = "approved"
	case "changes":
		status = "changes_requested"
	case "reject":
		status = "rejected"
	default:
		return ErrReviewInvalid
	}
	err := pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		if err := workflowLock(ctx, tx, importLock); err != nil {
			return err
		}
		if status == "approved" {
			if err := workflowLock(ctx, tx, stagingLock); err != nil {
				return err
			}
		}
		item, err := scanWorkflow(tx.QueryRow(ctx, `SELECT `+workflowColumns+`, payload
			FROM st2_submissions WHERE id = $1 AND status <> 'draft' AND status <> 'discarded' FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if item.Status != "pending" {
			return ErrReviewConflict
		}
		if note == "" && (status != "approved" || item.OwnerID == adminID) {
			return fmt.Errorf("%w: a review note is required", ErrReviewInvalid)
		}
		if status == "approved" {
			if err := validateReview(ctx, tx, item); err != nil {
				return err
			}
			if item.Release != nil {
				item.Release.ApprovedSystemCaps = systemCaps
			}
			if err := w.publish(ctx, tx, item, adminLogin); err != nil {
				return err
			}
		}
		return setDecision(ctx, tx, item, adminID, status, note)
	})
	return workflowError(err)
}

func (w *Workflow) publish(ctx context.Context, tx pgx.Tx, item workflowRow, adminLogin string) error {
	listing := item.payload.publicationListing()
	if item.Release != nil && len(w.key) != ed25519.PrivateKeySize {
		return fmt.Errorf("a valid Store signing key is required for release approval")
	}
	if item.base == "" {
		if _, err := tx.Exec(ctx, `INSERT INTO developers (id,name) VALUES ($1,$2) ON CONFLICT (id) DO NOTHING`,
			listing.DeveloperID, item.OwnerLogin); err != nil {
			return err
		}
	}
	media := make(map[string]catalog.Media, len(item.payload.Objects))
	for slot, object := range item.payload.Objects {
		if object.Staged {
			if err := w.storage.PromoteStaged(ctx, stagedKey(item.OwnerID, object.Media.SHA256), object.Media); err != nil {
				return err
			}
		}
		if slot != "package" {
			media[slot] = object.Media
		}
	}
	if err := recordMedia(ctx, tx, media); err != nil {
		return err
	}
	if err := importApp(ctx, tx, listing, media, item.Release != nil); err != nil {
		return err
	}
	if item.Release != nil {
		release := *item.Release
		release.Input.ApprovedBy = adminLogin
		if err := importRelease(ctx, tx, item.Slug, release, w.key); err != nil {
			return err
		}
	}
	if item.base == "" {
		if _, err := tx.Exec(ctx, "INSERT INTO st2_app_owners (app_id,developer_id,github_id) VALUES ($1,$2,$3)",
			item.Slug, listing.DeveloperID, item.OwnerID); err != nil {
			return err
		}
		return workflowAudit(ctx, tx, &item.ID, item.OwnerID, item.Slug, "establish_ownership", strconv.FormatInt(item.OwnerID, 10))
	}
	return nil
}
