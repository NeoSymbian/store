// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func importRelease(ctx context.Context, tx pgx.Tx, appID string, release catalog.PreparedRelease, key ed25519.PrivateKey) error {
	abi := release.ABI
	if abi == "" {
		abi = catalog.DefaultABI
	}
	var devKeyID *int64
	var result pgconn.CommandTag
	var err error
	if release.Format == "npk" {
		id, _, err := npkSigner(ctx, tx, release)
		if err != nil {
			return err
		}
		devKeyID = &id
		var keyTaken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM apps WHERE app_key = $1 AND id <> $2)`,
			release.Key, appID).Scan(&keyTaken); err != nil {
			return err
		}
		if keyTaken {
			return fmt.Errorf("app key %q belongs to another listing", release.Key)
		}
		result, err = tx.Exec(ctx, `UPDATE apps SET package_uid = $2, package_vendor = $3, app_key = $4
			WHERE id = $1 AND platform = 'neo'
			AND (package_uid IS NULL OR (package_uid = $2 AND package_vendor = $3 AND app_key = $4))`,
			appID, release.UID, release.Vendor, release.Key)
		if err != nil {
			return err
		}
	} else {
		result, err = tx.Exec(ctx, `UPDATE apps SET package_uid = $2, package_vendor = $3
			WHERE id = $1 AND platform = 's60'
			AND (package_uid IS NULL OR (package_uid = $2 AND package_vendor = $3))`,
			appID, release.UID, release.Vendor)
		if err != nil {
			return err
		}
	}
	if result.RowsAffected() == 0 {
		return errors.New("package must match the listing's platform, UID, vendor and app key")
	}

	major, minor, build := release.Version[0], release.Version[1], release.Version[2]
	var existingHash, existingFormat, existingStatus string
	err = tx.QueryRow(ctx, `SELECT sha256, format, status FROM releases
		WHERE app_id = $1 AND abi = $2 AND (major, minor, build) = ($3, $4, $5)`, appID, abi, major, minor, build).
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
	err = tx.QueryRow(ctx, `SELECT code, major, minor, build FROM releases WHERE app_id = $1 AND abi = $2
		ORDER BY code DESC LIMIT 1`, appID, abi).
		Scan(&previousCode, &previousVersion[0], &previousVersion[1], &previousVersion[2])
	switch {
	case err == nil:
		if slices.Compare(release.Version[:], previousVersion[:]) <= 0 {
			return errors.New("new release versions must increase")
		}
	case !errors.Is(err, pgx.ErrNoRows):
		return err
	}
	// SIS has no update code, so the store counts; an .npk carries its own, which updates compare (store.md).
	code := previousCode + 1
	if release.Format == "npk" {
		if release.Code <= previousCode {
			return fmt.Errorf("the manifest code %d must be greater than the last release's %d", release.Code, previousCode)
		}
		code = release.Code
	}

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
	// Only system capabilities the package asks for can be approved (NS07).
	approvedCaps := []string{}
	for _, c := range catalog.SystemCapabilities(capabilities) {
		if slices.Contains(release.ApprovedSystemCaps, c) {
			approvedCaps = append(approvedCaps, c)
		}
	}
	devices := release.Devices
	if devices == nil {
		devices = []string{}
	}
	protocol, err := catalog.ParseProtocol(release.Protocol)
	if err != nil {
		return err
	}
	var releaseID int64
	err = tx.QueryRow(ctx, `INSERT INTO releases
		(app_id, code, major, minor, build, format, sha256, controller, requested_caps, provenance, licence,
		 redistribution_proof, approver, notes, status, abi, devices, dev_key_id, approved_system_caps, channel, min_protocol,
		 compat, source_verified)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 'pending', $15, $16, $17, $18, $19, $20, $21, NOT $22)
		RETURNING id`,
		appID, code, major, minor, build, release.Format, release.SHA256, release.Metadata, capabilities,
		release.Input.Source, release.Input.Licence, release.Proof, release.Input.ApprovedBy, release.Input.Notes,
		abi, devices, devKeyID, approvedCaps, channel(release.Channel), protocol, release.Input.Compat,
		release.Input.SourceUnverified).
		Scan(&releaseID)
	if err != nil {
		return err
	}

	approval, err := catalog.SignApproval(key, catalog.ApprovalRecord{
		ID: releaseID, AppID: appID, UID: release.UID, Vendor: release.Vendor,
		Version: fmt.Sprintf("%d.%d.%d", major, minor, build), Code: code,
		Format: release.Format, ABI: abi, SHA256: release.SHA256, Size: release.Size,
		ApprovedSystemCaps: approvedCaps,
	})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE releases SET status = 'approved', approval_payload = $2, approval_signature = $3
		WHERE id = $1`, releaseID, approval.Payload, approval.Signature)
	return err
}

// npkSigner finds the active developer key that signed an .npk and checks that its owner holds the package UID and
// every EXE's UID3 and SID. It returns the key's id and owner.
func npkSigner(ctx context.Context, tx pgx.Tx, release catalog.PreparedRelease) (int64, int64, error) {
	pub, err := hex.DecodeString(release.SignerKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return 0, 0, errors.New("the package has no valid signer key")
	}
	var id, owner int64
	err = tx.QueryRow(ctx, `SELECT id, github_id FROM developer_keys WHERE pubkey = $1 AND revoked_at IS NULL`, pub).
		Scan(&id, &owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, 0, errors.New("the package is signed by a key that is not registered in the console, or was revoked")
	}
	if err != nil {
		return 0, 0, err
	}
	for _, uid := range append([]uint32{release.UID}, release.SIDs...) {
		var held bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM uid_ranges
			WHERE github_id = $1 AND $2 BETWEEN first_uid AND last_uid)`, owner, int64(uid)).Scan(&held); err != nil {
			return 0, 0, err
		}
		if !held {
			return 0, 0, fmt.Errorf("UID %#08x is outside the signer's reserved UID ranges", uid)
		}
	}
	return id, owner, nil
}

func listedReleases(ctx context.Context, tx pgx.Tx, appID, ch string, testers []string) ([]catalog.Release, error) {
	rows, err := tx.Query(ctx, `SELECT r.id, a.package_uid, r.code, format('%s.%s.%s', r.major, r.minor, r.build),
		r.format, r.sha256, r.notes, r.licence, a.package_vendor, b.size, r.requested_caps,
		r.approved_system_caps, r.abi, r.devices, r.approval_payload, r.approval_signature,
		r.channel, COALESCE(array_to_string(r.min_protocol, '.'), ''), r.compat, r.provenance, r.source_verified
		FROM releases r JOIN apps a ON a.id = r.app_id JOIN package_blobs b ON b.sha256 = r.sha256
		WHERE a.id = $1 AND a.status = 'listed' AND r.status = 'approved' AND (r.channel = 'stable' OR dev_visible(a.id, $2, $3))
		ORDER BY r.abi, r.code DESC`, appID, ch, testers)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (catalog.Release, error) {
		var release catalog.Release
		err := row.Scan(&release.ID, &release.UID, &release.Code, &release.Version,
			&release.Format, &release.SHA256, &release.Notes, &release.Licence, &release.Vendor,
			&release.Size, &release.Capabilities, &release.SystemCaps, &release.ABI, &release.Devices,
			&release.Approval.Payload, &release.Approval.Signature, &release.Channel, &release.Protocol, &release.Compat,
			&release.Source, &release.SourceVerified)
		release.Download = "/dl/" + release.SHA256
		return release, err
	})
}

// Download resolves an immutable digest through an approved release on a public listing.
// shortcut: a third-party Dev release downloads for anyone who knows its sha256 (only testers' indexes show it); check
// X-Neo-Tests here if Dev builds must stay private.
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
