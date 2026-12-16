// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// NS23 app reports.
var (
	ReportKinds    = []string{"rights", "broken", "info", "harmful"}
	ReportStatuses = []string{"open", "waiting", "resolved", "rejected", "hidden"}
)

const (
	trackerAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	// Per phone key or client address.
	reportsPerHour = 5
	MaxReportText  = 5000
)

// NewReport is a report as a phone or the website sends it; Source identifies the sender for the rate limit only.
type NewReport struct {
	App, Kind, Name, Email, Text, Via string
	Source                            []byte
}

type AppReport struct {
	ID       int64
	Tracker  string
	App      string
	Kind     string
	Name     string
	Email    string
	Via      string
	Status   string
	Created  time.Time
	Updated  time.Time
	Messages []ReportMessage
}

type ReportMessage struct {
	Author, Via, Body string
	Created           time.Time
}

func newTracker() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = trackerAlphabet[int(b[i])%len(trackerAlphabet)] // 256 % 32 == 0: uniform
	}
	return "NSR-" + string(b)
}

func tokenHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// CreateAppReport stores a report and its first message. It returns the report and the status-page token, which is
// shown once (the store keeps only its hash).
func (d *DB) CreateAppReport(ctx context.Context, in NewReport) (AppReport, string, error) {
	in.Text = strings.TrimSpace(in.Text)
	in.Email = strings.TrimSpace(in.Email)
	in.Name = strings.TrimSpace(in.Name)
	switch {
	case !slices.Contains(ReportKinds, in.Kind), in.Via != "phone" && in.Via != "web", !validReviewSlug(in.App):
		return AppReport{}, "", ErrReviewInvalid
	case in.Text == "" || len(in.Text) > MaxReportText || len(in.Name) > 200:
		return AppReport{}, "", fmt.Errorf("%w: the report needs text, at most %d bytes", ErrReviewInvalid, MaxReportText)
	case in.Email != "" && !ValidEmail(in.Email):
		return AppReport{}, "", fmt.Errorf("%w: the email address is not valid", ErrReviewInvalid)
	case in.Kind == "rights" && in.Email == "":
		return AppReport{}, "", fmt.Errorf("%w: a rights request needs an email address", ErrReviewInvalid)
	}
	source := sha256.Sum256(in.Source)
	raw := make([]byte, 18)
	_, _ = rand.Read(raw)
	token := base64.RawURLEncoding.EncodeToString(raw)
	report := AppReport{App: in.App, Kind: in.Kind, Name: in.Name, Email: in.Email, Via: in.Via, Status: "open"}
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var exists bool
		var recent int
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM apps WHERE id = $1 AND (status = 'listed' OR hidden)),
			(SELECT count(*) FROM app_reports WHERE source_hash = $2 AND created_at > now() - interval '1 hour')`,
			in.App, source[:]).Scan(&exists, &recent); err != nil {
			return err
		}
		if !exists {
			return ErrReviewNotFound
		}
		if recent >= reportsPerHour {
			return fmt.Errorf("%w: too many reports in the last hour", ErrReviewQuota)
		}
		// A savepoint per attempt, so a tracker collision doesn't end the transaction.
		for range 5 {
			report.Tracker = newTracker()
			nested, err := tx.Begin(ctx)
			if err != nil {
				return err
			}
			err = nested.QueryRow(ctx, `INSERT INTO app_reports (tracker, token_hash, app_id, kind, name, email, via, source_hash)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id, created_at, updated_at`,
				report.Tracker, tokenHash(token), in.App, in.Kind, in.Name, in.Email, in.Via, source[:]).
				Scan(&report.ID, &report.Created, &report.Updated)
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				if err := nested.Rollback(ctx); err != nil {
					return err
				}
				continue
			}
			if err != nil {
				return err
			}
			if err := nested.Commit(ctx); err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO app_report_messages (report_id, author, via, body) VALUES ($1, 'requester', $2, $3)`,
				report.ID, in.Via, in.Text)
			return err
		}
		return errors.New("no free report tracker")
	})
	if err != nil {
		return AppReport{}, "", err
	}
	report.Messages = []ReportMessage{{Author: "requester", Via: in.Via, Body: in.Text, Created: report.Created}}
	return report, token, nil
}

// ValidEmail accepts a bare address (no display name) with a dot in its domain, at most 254 bytes.
func ValidEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s && len(s) <= 254 && strings.Contains(s[strings.LastIndex(s, "@"):], ".")
}

// AppReport loads a report and its thread; a non-empty token must match its status-page token.
func (d *DB) AppReport(ctx context.Context, tracker, token string, checkToken bool) (AppReport, error) {
	var r AppReport
	var hash []byte
	err := d.pool.QueryRow(ctx, `SELECT id, tracker, app_id, kind, name, email, via, status, created_at, updated_at, token_hash
		FROM app_reports WHERE tracker = $1`, strings.ToUpper(tracker)).
		Scan(&r.ID, &r.Tracker, &r.App, &r.Kind, &r.Name, &r.Email, &r.Via, &r.Status, &r.Created, &r.Updated, &hash)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && checkToken && subtle.ConstantTimeCompare(hash, tokenHash(token)) != 1) {
		return AppReport{}, ErrReviewNotFound
	}
	if err != nil {
		return AppReport{}, err
	}
	rows, err := d.pool.Query(ctx, `SELECT author, via, body, created_at FROM app_report_messages
		WHERE report_id = $1 ORDER BY id`, r.ID)
	if err != nil {
		return AppReport{}, err
	}
	r.Messages, err = pgx.CollectRows(rows, pgx.RowToStructByPos[ReportMessage])
	return r, err
}

// AddReportMessage appends to a thread. A requester's message reopens a report that waits for them; the store's
// sets the status it chooses ("" keeps it).
func (d *DB) AddReportMessage(ctx context.Context, tracker, author, via, body, status string) error {
	body = strings.TrimSpace(body)
	if (author != "requester" && author != "store") || len(body) > MaxReportText ||
		(body == "" && status == "") || (status != "" && !slices.Contains(ReportStatuses, status)) {
		return ErrReviewInvalid
	}
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, `UPDATE app_reports SET updated_at = now(),
			status = CASE WHEN $2 <> '' THEN $2 WHEN $3 = 'requester' AND status = 'waiting' THEN 'open' ELSE status END
			WHERE tracker = $1 RETURNING id`, strings.ToUpper(tracker), status, author).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReviewNotFound
		}
		if err != nil || body == "" {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO app_report_messages (report_id, author, via, body) VALUES ($1, $2, $3, $4)`,
			id, author, via, body)
		return err
	})
}

// AppReports lists reports for the console, newest activity first; empty filters match all.
func (d *DB) AppReports(ctx context.Context, status, kind string) ([]AppReport, error) {
	rows, err := d.pool.Query(ctx, `SELECT id, tracker, app_id, kind, name, email, via, status, created_at, updated_at
		FROM app_reports WHERE ($1 = '' OR status = $1) AND ($2 = '' OR kind = $2)
		ORDER BY updated_at DESC LIMIT 200`, status, kind)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (AppReport, error) {
		var r AppReport
		err := row.Scan(&r.ID, &r.Tracker, &r.App, &r.Kind, &r.Name, &r.Email, &r.Via, &r.Status, &r.Created, &r.Updated)
		return r, err
	})
}
