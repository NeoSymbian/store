// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"slices"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/jackc/pgx/v5"
)

func importRelease(ctx context.Context, tx pgx.Tx, appID string, release catalog.PreparedRelease, key ed25519.PrivateKey) error {
	result, err := tx.Exec(ctx, `UPDATE apps SET package_uid = $2, package_vendor = $3
		WHERE id = $1 AND platform = 's60'
		AND (package_uid IS NULL OR (package_uid = $2 AND package_vendor = $3))`,
		appID, release.UID, release.Vendor)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return errors.New("package must match the listing's platform, UID and vendor")
	}

	major, minor, build := release.Version[0], release.Version[1], release.Version[2]
	var existingHash, existingFormat, existingStatus string
	err = tx.QueryRow(ctx, `SELECT sha256, format, status FROM releases
		WHERE app_id = $1 AND (major, minor, build) = ($2, $3, $4)`, appID, major, minor, build).
		Scan(&existingHash, &existingFormat, &existingStatus)
	switch {
	case err == nil:
		if existingHash == release.SHA256 && existingFormat == release.Format && existingStatus == "approved" {
			return nil
		}
		return errors.New("release version already exists with a different package, format or approval status")
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}

	var previousCode uint64
	var previousVersion [3]uint32
	err = tx.QueryRow(ctx, `SELECT code, major, minor, build FROM releases WHERE app_id = $1 ORDER BY code DESC LIMIT 1`, appID).
		Scan(&previousCode, &previousVersion[0], &previousVersion[1], &previousVersion[2])
	switch {
	case err == nil:
		if slices.Compare(release.Version[:], previousVersion[:]) <= 0 {
			return errors.New("new release versions must increase")
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}
	code := previousCode + 1

	if _, err := tx.Exec(ctx, `INSERT INTO package_blobs (sha256, size) VALUES ($1, $2)
		ON CONFLICT (sha256) DO NOTHING`, release.SHA256, release.Size); err != nil {
		return err
	}
	var storedSize int64
	if err := tx.QueryRow(ctx, `SELECT size FROM package_blobs WHERE sha256 = $1`, release.SHA256).Scan(&storedSize); err != nil {
		return err
	}
	if storedSize != release.Size {
		return errors.New("stored package size does not match the release")
	}

	capabilities := release.Capabilities
	if capabilities == nil {
		capabilities = []string{}
	}
	var releaseID int64
	err = tx.QueryRow(ctx, `INSERT INTO releases
		(app_id, code, major, minor, build, format, sha256, controller, requested_caps, provenance, licence,
		 redistribution_proof, approver, notes, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 'pending') RETURNING id`,
		appID, code, major, minor, build, release.Format, release.SHA256, release.Metadata, capabilities,
		release.Input.Source, release.Input.Licence, release.Proof, release.Input.ApprovedBy, release.Input.Notes).
		Scan(&releaseID)
	if err != nil {
		return err
	}

	approval, err := catalog.SignApproval(key, catalog.ApprovalRecord{
		ID: releaseID, AppID: appID, UID: release.UID, Vendor: release.Vendor,
		Version: fmt.Sprintf("%d.%d.%d", major, minor, build), Code: code,
		Format: release.Format, SHA256: release.SHA256, Size: release.Size,
		ApprovedSystemCaps: []string{},
	})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE releases SET status = 'approved', approval_payload = $2, approval_signature = $3
		WHERE id = $1`, releaseID, approval.Payload, approval.Signature)
	return err
}

func listedReleases(ctx context.Context, tx pgx.Tx, appID string) ([]catalog.Release, error) {
	rows, err := tx.Query(ctx, `SELECT r.id, a.package_uid, r.code, format('%s.%s.%s', r.major, r.minor, r.build),
		r.format, r.sha256, r.notes, r.licence, a.package_vendor, b.size, r.requested_caps,
		r.approval_payload, r.approval_signature
		FROM releases r JOIN apps a ON a.id = r.app_id JOIN package_blobs b ON b.sha256 = r.sha256
		WHERE a.id = $1 AND a.status = 'listed' AND r.status = 'approved'
		ORDER BY r.code DESC`, appID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (catalog.Release, error) {
		var release catalog.Release
		err := row.Scan(&release.ID, &release.UID, &release.Code, &release.Version,
			&release.Format, &release.SHA256, &release.Notes, &release.Licence, &release.Vendor,
			&release.Size, &release.Capabilities, &release.Approval.Payload, &release.Approval.Signature)
		release.Download = "/dl/" + release.SHA256
		return release, err
	})
}

// Download resolves an immutable digest through an approved release on a public listing.
func (d *DB) Download(ctx context.Context, sha string) (catalog.PackageDownload, error) {
	var item catalog.PackageDownload
	err := d.pool.QueryRow(ctx, `SELECT a.id, format('%s.%s.%s', r.major, r.minor, r.build), r.format, b.sha256, b.size
		FROM releases r JOIN apps a ON a.id = r.app_id JOIN package_blobs b ON b.sha256 = r.sha256
		WHERE b.sha256 = $1 AND a.status = 'listed' AND r.status = 'approved'
		ORDER BY a.id COLLATE "C", r.code DESC LIMIT 1`, sha).
		Scan(&item.AppID, &item.Version, &item.Format, &item.SHA256, &item.Size)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.PackageDownload{}, catalog.ErrNotFound
	}
	return item, err
}
