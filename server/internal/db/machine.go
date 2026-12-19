// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/npk"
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
// MachineSource is what a build says about the source of a package it publishes (`neo publish`, ST16): the SPDX
// licence and the repository at the build's commit. Both are optional; a system app's first release needs them.
type MachineSource struct {
	Licence, URL string
}

// machineLicences are the licences NeoSymbian's own apps carry (CLAUDE.md: GPL-3.0 for Slint apps, else Apache-2.0).
var machineLicences = map[string]bool{"GPL-3.0-only": true, "Apache-2.0": true}

var machineSourceURL = regexp.MustCompile(`^https://github\.com/NeoSymbian/[a-z0-9-]+/tree/[0-9a-f]{40}$`)

func (s MachineSource) check() error {
	if s.Licence != "" && !machineLicences[s.Licence] {
		return fmt.Errorf("%w: licence %q is not GPL-3.0-only or Apache-2.0", ErrReviewInvalid, s.Licence)
	}
	if s.URL != "" && !machineSourceURL.MatchString(s.URL) {
		return fmt.Errorf("%w: the source must be https://github.com/NeoSymbian/<repo>/tree/<commit>", ErrReviewInvalid)
	}
	return nil
}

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
func (w *Workflow) MachineRelease(ctx context.Context, body io.Reader, channel string, ts int64, sig []byte, now time.Time, source MachineSource) (MachineResult, error) {
	var result MachineResult
	if err := source.check(); err != nil {
		return result, err
	}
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
		pub, err1 := hex.DecodeString(release.SignerKey)
		sum, err2 := hex.DecodeString(release.SHA256)
		if release.Format == "npk" && (err1 != nil || err2 != nil || len(pub) != ed25519.PublicKeySize || len(sum) != 32 ||
			!ed25519.Verify(pub, UploadMessage([32]byte(sum), channel, ts), sig)) {
			stepErr = fmt.Errorf("%w: the upload signature does not match the package's signing key", ErrReviewInvalid)
			return stepErr
		}
		result, stepErr = w.publishBuild(ctx, release, original, buildUpload{channel: channel, source: source,
			sourceVerified: true, approve: func(owner, system int64, _ catalog.PreparedRelease) string {
				if owner == system {
					return "Automatic: a system developer release on the Dev channel (NS18)."
				}
				return ""
			}})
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

// buildUpload says how publishBuild takes a build's package: from `neo publish` (NS18) or from a repo's CI (NS19).
type buildUpload struct {
	channel        string
	source         MachineSource // URL: the release's source; Licence: a built-in app's first release (NS18 only)
	notes          string
	sourceVerified bool
	// approve returns the note of an automatic approval, or "" to leave the release in review.
	approve func(owner, system int64, release catalog.PreparedRelease) string
	// authorize is set for a CI upload: it checks the repo link or API token in the signer's transaction (app is the
	// listing, keyID the package's signing key). A CI upload supersedes the app's open CI submission, is rate limited,
	// skips the console's submit quota and leaves a 'ci_upload' audit row with ciNote.
	authorize func(ctx context.Context, tx pgx.Tx, app string, owner, keyID int64) error
	ciNote    string
}

// publishBuild makes a submission of a build's verified package and submits it; approve may approve it at once.
func (w *Workflow) publishBuild(ctx context.Context, release catalog.PreparedRelease, original io.Reader, up buildUpload) (MachineResult, error) {
	result := MachineResult{Code: release.Code,
		Version: fmt.Sprintf("%d.%d.%d", release.Version[0], release.Version[1], release.Version[2])}
	if release.Format != "npk" {
		return result, fmt.Errorf("%w: builds upload .npk packages only", ErrReviewInvalid)
	}
	system, err := w.db.SystemDeveloper(ctx)
	if err != nil {
		return result, err
	}
	var owner int64
	var login, licence, category string
	listed := true
	err = pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		var err error
		var keyID int64
		if keyID, owner, err = npkSigner(ctx, tx, release); err != nil {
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
		err = tx.QueryRow(ctx, `SELECT a.id, a.licence, COALESCE(a.category_id, '') FROM apps a
			JOIN st2_app_owners o ON o.app_id = a.id AND o.developer_id = a.developer_id
			WHERE a.app_key = $1 AND o.github_id = $2`, release.Key, owner).Scan(&result.App, &licence, &category)
		if errors.Is(err, pgx.ErrNoRows) && up.authorize == nil && owner == system && release.UID >= npk.SystemFirstUID && release.UID <= npk.SystemLastUID {
			listed = false // a system app's first release makes its listing (ST16)
			return refuseCIKey(ctx, tx, keyID)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: no listing of yours has the app key %q; publish its first release from the console",
				ErrReviewNotFound, release.Key)
		}
		if err != nil {
			return err
		}
		if up.authorize == nil {
			return refuseCIKey(ctx, tx, keyID)
		}
		return up.authorize(ctx, tx, result.App, owner, keyID)
	})
	if err != nil {
		return result, err
	}
	source := up.source
	if !listed && (source.Licence == "" || source.URL == "") {
		return result, fmt.Errorf("%w: a built-in app's first release needs its licence and source", ErrReviewInvalid)
	}
	if !listed {
		result.App, licence = release.Key, source.Licence
	}

	if up.authorize != nil {
		if err := w.ciOpen(ctx, owner, result.App, up.channel, release); err != nil {
			return result, err
		}
	} else if listed && owner == system && category == SystemCategory {
		// a build that died mid-upload leaves its draft, and an open draft blocks the next one; built-in apps take
		// builds only (no console drafts), so the leftover is dropped
		var stale int64
		err := w.db.pool.QueryRow(ctx, `SELECT id FROM st2_submissions WHERE owner_id = $1 AND slug = $2 AND status = 'draft'`,
			owner, result.App).Scan(&stale)
		if err == nil {
			err = w.Discard(ctx, owner, stale)
		}
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return result, err
		}
	}
	id, err := w.CreateDraft(ctx, owner, login, result.App)
	if err != nil {
		return result, err
	}
	result.Submission = id
	if !listed {
		if err := w.systemListing(ctx, owner, id, release, source); err != nil {
			return result, w.discardAfter(ctx, owner, id, err)
		}
	}
	release.Channel = up.channel
	release.Input = catalog.ReleaseInput{Source: "neo publish (signed upload)", Licence: licence, Notes: up.notes,
		SourceUnverified: !up.sourceVerified}
	if source.URL != "" {
		release.Input.Source = source.URL
	}
	release.Proof = []byte{} // NS12 proofs are for SIS; the column is NOT NULL
	if release.Input.Licence == "" {
		release.Input.Licence = "see the listing"
	}
	if err := w.attach(ctx, owner, id, "package", release.Media(), original, &release); err != nil {
		return result, w.discardAfter(ctx, owner, id, err)
	}
	if err := w.submit(ctx, owner, id, up.authorize == nil && owner != system, up.ciNote); err != nil {
		return result, w.discardAfter(ctx, owner, id, err)
	}
	result.Status = "pending"
	if note := up.approve(owner, system, release); note != "" {
		if err := w.Decide(ctx, owner, login, id, "approve", note, catalog.SystemCapabilities(release.Capabilities)); err != nil {
			return result, err
		}
		result.Status = "approved"
	}
	return result, nil
}

// systemListing fills a new built-in app's draft from its package (ST16): the English name and caption, the
// "Built-in apps" category, the licence and source the build sent, and the package's icon.
func (w *Workflow) systemListing(ctx context.Context, owner, id int64, release catalog.PreparedRelease, source MachineSource) error {
	kind := "app"
	if release.Group == "Games" {
		kind = "game"
	}
	summary := release.Caption
	if summary == "" {
		summary = release.Name
	}
	err := w.SaveListing(ctx, owner, id, ListingEdit{Name: release.Name, Summary: summary,
		Description: summary + "\n\nBuilt into NeoSymbian. This listing brings its updates.",
		Category:    SystemCategory, Kind: kind, Licence: source.Licence, SourceURL: source.URL})
	if err != nil || release.Icon == nil {
		return err
	}
	return w.UploadMedia(ctx, owner, id, "icon", bytes.NewReader(release.Icon))
}

// SystemCategory holds the built-in apps' listings (migration 010).
const SystemCategory = "system"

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
