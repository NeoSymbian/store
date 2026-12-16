// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// SetHidden hides a listed app (NS23: a removal request; out of every index and download) or lists a hidden one again.
// Catalogue imports keep a hidden listing hidden (import.go).
func (d *DB) SetHidden(ctx context.Context, adminID int64, appID string, hidden bool, note string) error {
	if adminID <= 0 || !validReviewSlug(appID) || len(note) > 500 {
		return ErrReviewInvalid
	}
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE apps SET hidden = $2, status = CASE WHEN $2 THEN 'draft' ELSE 'listed' END
			WHERE id = $1 AND hidden <> $2 AND (hidden OR status = 'listed')`, appID, hidden)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return fmt.Errorf("%w: %s is not a listed (or hidden) app", ErrReviewNotFound, appID)
		}
		action := "unhide"
		if hidden {
			action = "hide"
		}
		return workflowAudit(ctx, tx, nil, adminID, appID, action, note)
	})
}

// HiddenApps lists the hidden listings, for the console.
func (d *DB) HiddenApps(ctx context.Context) ([]string, error) {
	rows, err := d.pool.Query(ctx, `SELECT id FROM apps WHERE hidden ORDER BY id COLLATE "C"`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// GradeChange is one line of a grades file: an app's release by version, and its new grade (NS24).
type GradeChange struct {
	App     string         `json:"app"`
	Version string         `json:"version"`
	Compat  catalog.Compat `json:"compat"`
}

// GradeDiff is a change set against what the store holds; Before is nil for a release never graded.
type GradeDiff struct {
	GradeChange
	ReleaseID int64
	Code      uint64
	Channel   string
	Before    *catalog.Compat
}

func parseVersion(text string) ([3]int64, error) {
	var v [3]int64
	parts := strings.Split(text, ".")
	if len(parts) != 3 {
		return v, fmt.Errorf("version %q must be MAJOR.MINOR.BUILD", text)
	}
	for i, part := range parts {
		n, err := strconv.ParseInt(part, 10, 32)
		if err != nil || n < 0 {
			return v, fmt.Errorf("version %q must be MAJOR.MINOR.BUILD", text)
		}
		v[i] = n
	}
	return v, nil
}

// DiffGrades resolves each change to its approved SIS release and the grade it has now.
func (d *DB) DiffGrades(ctx context.Context, changes []GradeChange) ([]GradeDiff, error) {
	out := make([]GradeDiff, 0, len(changes))
	for _, c := range changes {
		if err := c.Compat.Validate(); err != nil {
			return nil, fmt.Errorf("%s %s: %w", c.App, c.Version, err)
		}
		v, err := parseVersion(c.Version)
		if err != nil {
			return nil, err
		}
		diff := GradeDiff{GradeChange: c}
		err = d.pool.QueryRow(ctx, `SELECT id, code, channel, compat FROM releases
			WHERE app_id = $1 AND (major, minor, build) = ($2, $3, $4) AND abi = $5 AND status = 'approved'
			  AND format IN ('sis', 'sisx')`, c.App, v[0], v[1], v[2], catalog.DefaultABI).
			Scan(&diff.ReleaseID, &diff.Code, &diff.Channel, &diff.Before)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("%w: no approved classic release %s of %s", ErrReviewNotFound, c.Version, c.App)
		}
		if err != nil {
			return nil, err
		}
		out = append(out, diff)
	}
	return out, nil
}

// setGrade stores a grade; a grade below B takes a Stable release back to Dev (NS24), in the same statement.
func setGrade(ctx context.Context, tx pgx.Tx, actor, releaseID int64, c catalog.Compat, source string) error {
	var app string
	err := tx.QueryRow(ctx, `UPDATE releases SET compat = $2,
		channel = CASE WHEN $3 THEN channel ELSE 'dev' END WHERE id = $1 RETURNING app_id`,
		releaseID, c, catalog.StableGrade(c.Grade)).Scan(&app)
	if err != nil {
		return err
	}
	return workflowAudit(ctx, tx, nil, actor, app, "grade", fmt.Sprintf("release %d: %s %s", releaseID, c.Grade, source))
}

// ApplyGrades stores every change at once (the operator CLI's --apply).
func (d *DB) ApplyGrades(ctx context.Context, actor int64, diffs []GradeDiff, source string) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		for _, diff := range diffs {
			if err := setGrade(ctx, tx, actor, diff.ReleaseID, diff.Compat, source); err != nil {
				return fmt.Errorf("%s %s: %w", diff.App, diff.Version, err)
			}
		}
		return nil
	})
}

// ProposeGrades queues the changes for the owner (a regrade run, --propose); a newer proposal replaces an open one.
func (d *DB) ProposeGrades(ctx context.Context, diffs []GradeDiff, source string) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		for _, diff := range diffs {
			if _, err := tx.Exec(ctx, `INSERT INTO compat_proposals (release_id, compat, source) VALUES ($1, $2, $3)
				ON CONFLICT (release_id) WHERE decision IS NULL DO UPDATE SET compat = EXCLUDED.compat,
				source = EXCLUDED.source, created_at = now()`, diff.ReleaseID, diff.Compat, source); err != nil {
				return fmt.Errorf("%s %s: %w", diff.App, diff.Version, err)
			}
		}
		return nil
	})
}

// GradeProposal is an open proposal with what the release has now, for the console's Grades page.
type GradeProposal struct {
	ID       int64
	App      string
	Version  string
	Channel  string
	Before   *catalog.Compat
	Proposed catalog.Compat
	Source   string
	Created  time.Time
}

func (d *DB) GradeProposals(ctx context.Context) ([]GradeProposal, error) {
	rows, err := d.pool.Query(ctx, `SELECT p.id, r.app_id, format('%s.%s.%s', r.major, r.minor, r.build), r.channel,
			r.compat, p.compat, p.source, p.created_at
		FROM compat_proposals p JOIN releases r ON r.id = p.release_id
		WHERE p.decision IS NULL ORDER BY r.app_id COLLATE "C", p.id LIMIT 500`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[GradeProposal])
}

// DecideGrade approves (stores the grade) or rejects an open proposal.
func (d *DB) DecideGrade(ctx context.Context, ownerID, id int64, approve bool) error {
	if ownerID <= 0 || id <= 0 {
		return ErrReviewInvalid
	}
	decision := "rejected"
	if approve {
		decision = "approved"
	}
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var releaseID int64
		var c catalog.Compat
		var source string
		err := tx.QueryRow(ctx, `UPDATE compat_proposals SET decision = $2, decided_by = $3, decided_at = now()
			WHERE id = $1 AND decision IS NULL RETURNING release_id, compat, source`, id, decision, ownerID).
			Scan(&releaseID, &c, &source)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: no open grade proposal %d", ErrReviewNotFound, id)
		}
		if err != nil || !approve {
			return err
		}
		return setGrade(ctx, tx, ownerID, releaseID, c, source)
	})
}

// The console reaches these through the Workflow, like the rest of moderation.

func (w *Workflow) SetHidden(ctx context.Context, adminID int64, appID string, hidden bool, note string) error {
	return w.db.SetHidden(ctx, adminID, appID, hidden, note)
}

func (w *Workflow) HiddenApps(ctx context.Context) ([]string, error) { return w.db.HiddenApps(ctx) }

func (w *Workflow) GradeProposals(ctx context.Context) ([]GradeProposal, error) {
	return w.db.GradeProposals(ctx)
}

func (w *Workflow) DecideGrade(ctx context.Context, ownerID, id int64, approve bool) error {
	return w.db.DecideGrade(ctx, ownerID, id, approve)
}

// GradeRefusal turns migration 011's Stable-grade check into an invalid-request error the console can show.
func GradeRefusal(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.ConstraintName == "releases_stable_grade" {
		return fmt.Errorf("%w: only a release graded A or B can be on Stable (NS24)", ErrReviewInvalid)
	}
	return err
}
