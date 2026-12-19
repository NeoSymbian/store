// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/ci"
	"github.com/NeoSymbian/store/server/internal/npk"
	"github.com/jackc/pgx/v5"
)

// ErrUnauthorized (401) and ErrForbidden (403) are a CI upload's credential problems (NS19).
var (
	ErrUnauthorized = errors.New("not authorised")
	ErrForbidden    = errors.New("not allowed")
)

// MaxNotes is the most release notes a CI upload carries (X-Neo-Notes).
const MaxNotes = 4096

var ciSourceURL = regexp.MustCompile(`^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/tree/[0-9a-f]{40}$`)

// CIUpload is a CI upload (POST /v1/ci/releases, NS19): verified GitHub OIDC claims or an API token, and what the
// upload says about the release.
type CIUpload struct {
	Channel string
	Claims  *ci.Claims // signature, issuer, audience and lifetime already checked
	Token   string
	Notes   string
	Source  string // X-Neo-Source: only with Token
}

// CIResult is the upload's reply. Release is the submission (the console's /console/submissions/<id>).
type CIResult struct {
	Release int64  `json:"release"`
	App     string `json:"app"`
	Version string `json:"version"`
	Code    uint64 `json:"code"`
	Channel string `json:"channel"`
	State   string `json:"state"` // approved | review
	URL     string `json:"url"`
}

// SetCILimits changes the CI upload rate limits (tests).
func (w *Workflow) SetCILimits(perAppHour, perDeveloperDay int) {
	w.ciLimits = [2]int{perAppHour, perDeveloperDay}
}

// CIRelease publishes an .npk from a repo's CI. The listing must exist. Third-party Dev uploads asking only for user
// capabilities are approved at once; the rest wait for review. System UIDs publish from atlas (/v1/dev/releases) only.
func (w *Workflow) CIRelease(ctx context.Context, body io.Reader, up CIUpload) (CIResult, error) {
	result := CIResult{Channel: up.Channel}
	if up.Channel != catalog.ChannelDev && up.Channel != catalog.ChannelStable {
		return result, fmt.Errorf("%w: the channel must be dev or stable", ErrReviewInvalid)
	}
	if len(up.Notes) > MaxNotes || !utf8.ValidString(up.Notes) || strings.ContainsRune(up.Notes, 0) {
		return result, fmt.Errorf("%w: the release notes must be UTF-8 text of at most %d bytes", ErrReviewInvalid, MaxNotes)
	}
	opts := buildUpload{channel: up.Channel, notes: up.Notes, sourceVerified: true,
		approve: func(_, _ int64, release catalog.PreparedRelease) string {
			if up.Channel == catalog.ChannelDev && len(catalog.SystemCapabilities(release.Capabilities)) == 0 {
				return "Automatic: a CI build on the Dev channel with user capabilities only (NS19)."
			}
			return ""
		}}
	if up.Claims != nil {
		if err := w.oidcUpload(ctx, *up.Claims, &opts); err != nil {
			return result, err
		}
	} else if err := w.tokenUpload(ctx, up, &opts); err != nil {
		return result, err
	}
	if err := acquireUpload(ctx, w.uploads); err != nil {
		return result, err
	}
	defer func() { <-w.uploads }()
	var stepErr error
	err := catalog.WithPreparedPackage(body, "upload.npk", func(release catalog.PreparedRelease, original io.Reader) error {
		if release.UID >= npk.SystemFirstUID && release.UID <= npk.SystemLastUID {
			stepErr = fmt.Errorf("%w: UID %#08x is in NeoSymbian's block; system apps publish from atlas", ErrForbidden, release.UID)
			return stepErr
		}
		var built MachineResult
		built, stepErr = w.publishBuild(ctx, release, original, opts)
		result.Release, result.App, result.Version, result.Code = built.Submission, built.App, built.Version, built.Code
		result.State = map[string]string{"approved": "approved", "pending": "review"}[built.Status]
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

// oidcUpload checks what doesn't need the package (the jti) and sets the link check: the app's link must match the
// token's repository_id and job_workflow_ref; Dev needs a push to the Dev branch, Stable a v* tag from a push or a
// release, in the link's environment; a CI key must be the link's.
func (w *Workflow) oidcUpload(ctx context.Context, c ci.Claims, opts *buildUpload) error {
	repoID, err := strconv.ParseInt(c.RepositoryID, 10, 64)
	opts.source.URL = "https://github.com/" + c.Repository + "/tree/" + c.SHA
	if err != nil || !ciSourceURL.MatchString(opts.source.URL) {
		return fmt.Errorf("%w: the token lacks a repository, repository_id or sha", ErrUnauthorized)
	}
	if _, err := w.db.pool.Exec(ctx, `DELETE FROM oidc_jti WHERE expires_at < now()`); err != nil {
		return err
	}
	tag, err := w.db.pool.Exec(ctx, `INSERT INTO oidc_jti (jti, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
		c.JTI, time.Unix(c.Expires, 0))
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: this OIDC token was already used", ErrUnauthorized)
	}
	opts.ciNote = "oidc " + c.Repository + "@" + c.SHA + " " + c.Ref
	opts.authorize = func(ctx context.Context, tx pgx.Tx, app string, owner, keyID int64) error {
		var link int64
		var branch, env string
		err := tx.QueryRow(ctx, `SELECT l.id, l.dev_branch, l.stable_env FROM repo_links l
			JOIN link_apps a ON a.link_id = l.id AND a.app_id = $1
			WHERE l.github_id = $2 AND l.removed_at IS NULL AND l.repository_id = $3 AND $4 = $5 || '/' || l.workflow || '@' || $6`,
			app, owner, repoID, c.JobWorkflowRef, c.Repository, c.Ref).Scan(&link, &branch, &env)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("%w: no repo link of %s matches repository id %s and workflow %s", ErrForbidden, app, c.RepositoryID, c.JobWorkflowRef)
		}
		if err != nil {
			return err
		}
		switch {
		case opts.channel == catalog.ChannelDev && (c.Ref != "refs/heads/"+branch || c.EventName != "push"):
			return fmt.Errorf("%w: Dev publishes on a push to refs/heads/%s, not a %s to %s", ErrForbidden, branch, c.EventName, c.Ref)
		case opts.channel == catalog.ChannelStable && !strings.HasPrefix(c.Ref, "refs/tags/v"):
			return fmt.Errorf("%w: Stable publishes from a v* tag, not %s", ErrForbidden, c.Ref)
		case opts.channel == catalog.ChannelStable && c.EventName != "push" && c.EventName != "release":
			return fmt.Errorf("%w: Stable publishes on a push or a release, not a %s", ErrForbidden, c.EventName)
		case opts.channel == catalog.ChannelStable && c.Environment != env:
			return fmt.Errorf("%w: Stable publishes from the GitHub environment %q", ErrForbidden, env)
		}
		return ciKeyCheck(ctx, tx, keyID, app, &link)
	}
	return nil
}

// tokenUpload checks the API token (not expired or revoked, its channels) and sets the app check.
func (w *Workflow) tokenUpload(ctx context.Context, up CIUpload, opts *buildUpload) error {
	var id, owner int64
	var apps, channels []string
	err := w.db.pool.QueryRow(ctx, `UPDATE api_tokens SET last_used_at = now()
		WHERE sha256 = $1 AND revoked_at IS NULL AND expires_at > now() RETURNING id, github_id, apps, channels`,
		ci.HashToken(up.Token)).Scan(&id, &owner, &apps, &channels)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: the API token is unknown, expired or revoked", ErrUnauthorized)
	}
	if err != nil {
		return err
	}
	if !slices.Contains(channels, up.Channel) {
		return fmt.Errorf("%w: the API token does not cover the %s channel", ErrForbidden, up.Channel)
	}
	if up.Source != "" {
		if !ciSourceURL.MatchString(up.Source) {
			return fmt.Errorf("%w: the source must be https://github.com/<owner>/<repo>/tree/<commit>", ErrReviewInvalid)
		}
		opts.source.URL, opts.sourceVerified = up.Source, false
	}
	opts.ciNote = "token " + strconv.FormatInt(id, 10)
	opts.authorize = func(ctx context.Context, tx pgx.Tx, app string, signer, keyID int64) error {
		if signer != owner || !slices.Contains(apps, app) {
			return fmt.Errorf("%w: the API token does not cover %s", ErrForbidden, app)
		}
		return ciKeyCheck(ctx, tx, keyID, app, nil)
	}
	return nil
}

// ciKeyCheck lets a CI key sign only its own link's apps: the link that authorised the upload, or for a token any
// active link of the app.
func ciKeyCheck(ctx context.Context, tx pgx.Tx, keyID int64, app string, link *int64) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT k.link_id IS NULL OR k.link_id IS NOT DISTINCT FROM $3::bigint OR ($3 IS NULL AND
		EXISTS (SELECT 1 FROM link_apps a JOIN repo_links l ON l.id = a.link_id AND l.removed_at IS NULL
			WHERE a.link_id = k.link_id AND a.app_id = $2)) FROM developer_keys k WHERE k.id = $1`, keyID, app, link).Scan(&ok)
	if err == nil && !ok {
		return fmt.Errorf("%w: the package is signed by the CI key of another repo link", ErrForbidden)
	}
	return err
}

// ciOpen applies the CI rate limits and drops the app's open submission from an earlier CI upload, which the new
// build supersedes. A console draft stays and blocks the upload (409).
func (w *Workflow) ciOpen(ctx context.Context, owner int64, app string) error {
	return pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		var hour, day int
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE app_id = $2 AND created_at >= now() - interval '1 hour'), count(*)
			FROM st2_audit WHERE actor_id = $1 AND action = 'ci_upload' AND created_at >= now() - interval '24 hours'`,
			owner, app).Scan(&hour, &day); err != nil {
			return err
		}
		if hour >= w.ciLimits[0] || day >= w.ciLimits[1] {
			return fmt.Errorf("%w: at most %d CI uploads an hour per app and %d a day per developer", ErrReviewQuota,
				w.ciLimits[0], w.ciLimits[1])
		}
		rows, err := tx.Query(ctx, `UPDATE st2_submissions s SET status = 'discarded', payload = '{}', updated_at = now()
			WHERE owner_id = $1 AND slug = $2 AND status IN ('draft', 'pending')
			AND EXISTS (SELECT 1 FROM st2_audit c WHERE c.revision_id = s.id AND c.action = 'ci_upload') RETURNING id`, owner, app)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return err
		}
		for _, id := range ids {
			if err := workflowAudit(ctx, tx, &id, owner, app, "discard", "superseded by a CI upload"); err != nil {
				return err
			}
		}
		return nil
	})
}

// RepoLink links a GitHub repo's workflow to some of a developer's apps (NS19).
type RepoLink struct {
	ID, GitHubID, RepositoryID              int64
	Repository, Workflow, DevBranch, Stable string
	Apps                                    []string
	CreatedAt                               time.Time
	RemovedAt                               *time.Time
}

// AddRepoLink records a link; the developer must own every app, and an app has at most one active link per repo.
func (d *DB) AddRepoLink(ctx context.Context, link RepoLink) (int64, error) {
	if link.GitHubID <= 0 || link.RepositoryID <= 0 || len(link.Apps) == 0 {
		return 0, fmt.Errorf("%w: a developer, a repository id and at least one app are required", ErrReviewInvalid)
	}
	var id int64
	// shortcut: the one-link-per-repo-and-app check races with a concurrent add, fine for the operator CLI; lock when
	// the console (ST18) adds links
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var owned, linked int
		if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM st2_app_owners WHERE github_id = $1 AND app_id = ANY($2)),
			(SELECT count(*) FROM link_apps a JOIN repo_links l ON l.id = a.link_id
				WHERE l.removed_at IS NULL AND l.repository_id = $3 AND a.app_id = ANY($2))`,
			link.GitHubID, link.Apps, link.RepositoryID).Scan(&owned, &linked); err != nil {
			return err
		}
		if owned != len(slices.Compact(slices.Sorted(slices.Values(link.Apps)))) {
			return fmt.Errorf("%w: the developer must own every app", ErrReviewInvalid)
		}
		if linked > 0 {
			return fmt.Errorf("%w: an app is already linked to this repository", ErrReviewConflict)
		}
		err := tx.QueryRow(ctx, `INSERT INTO repo_links (github_id, repository, repository_id, workflow, dev_branch, stable_env)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`, link.GitHubID, link.Repository, link.RepositoryID, link.Workflow,
			link.DevBranch, link.Stable).Scan(&id)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrReviewInvalid, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO link_apps (link_id, app_id) SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING`,
			id, link.Apps); err != nil {
			return err
		}
		return workflowAudit(ctx, tx, nil, link.GitHubID, "", "ci_link_add",
			fmt.Sprintf("%d %s %s", id, link.Repository, strings.Join(link.Apps, ",")))
	})
	return id, err
}

// RepoLinks lists the links of a developer (0: everyone's), newest first.
func (d *DB) RepoLinks(ctx context.Context, githubID int64) ([]RepoLink, error) {
	rows, err := d.pool.Query(ctx, `SELECT l.id, l.github_id, l.repository_id, l.repository, l.workflow, l.dev_branch,
		l.stable_env, COALESCE((SELECT array_agg(app_id ORDER BY app_id) FROM link_apps WHERE link_id = l.id), '{}'),
		l.created_at, l.removed_at FROM repo_links l WHERE $1 = 0 OR l.github_id = $1 ORDER BY l.id DESC`, githubID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[RepoLink])
}

// RemoveRepoLink ends a link: its OIDC uploads and its CI keys stop working; published releases stay.
func (d *DB) RemoveRepoLink(ctx context.Context, id int64) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var owner int64
		err := tx.QueryRow(ctx, `UPDATE repo_links SET removed_at = now() WHERE id = $1 AND removed_at IS NULL RETURNING github_id`,
			id).Scan(&owner)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReviewNotFound
		}
		if err != nil {
			return err
		}
		return workflowAudit(ctx, tx, nil, owner, "", "ci_link_remove", strconv.FormatInt(id, 10))
	})
}

// AddCIKey registers a link's CI signing key (kind = ci): it signs only that link's apps.
func (d *DB) AddCIKey(ctx context.Context, linkID int64, pub []byte, label string) error {
	var owner int64
	err := d.pool.QueryRow(ctx, `SELECT github_id FROM repo_links WHERE id = $1 AND removed_at IS NULL`, linkID).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrReviewNotFound
	}
	if err != nil {
		return err
	}
	return d.addKey(ctx, owner, pub, label, &linkID)
}

// NewToken makes an API token for some of a developer's apps and channels, valid for days (at most 365). The token is
// returned once; the store keeps its sha256.
func (d *DB) NewToken(ctx context.Context, githubID int64, apps, channels []string, days int) (int64, string, error) {
	if githubID <= 0 || len(apps) == 0 || len(channels) == 0 || days < 1 || days > 365 {
		return 0, "", fmt.Errorf("%w: a developer, apps, channels and 1 to 365 days are required", ErrReviewInvalid)
	}
	for _, c := range channels {
		if c != catalog.ChannelDev && c != catalog.ChannelStable {
			return 0, "", fmt.Errorf("%w: channels are dev and stable", ErrReviewInvalid)
		}
	}
	token := ci.NewToken()
	var id int64
	err := pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var owned int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM st2_app_owners WHERE github_id = $1 AND app_id = ANY($2)`,
			githubID, apps).Scan(&owned); err != nil {
			return err
		}
		if owned != len(slices.Compact(slices.Sorted(slices.Values(apps)))) {
			return fmt.Errorf("%w: the developer must own every app", ErrReviewInvalid)
		}
		if err := tx.QueryRow(ctx, `INSERT INTO api_tokens (github_id, sha256, apps, channels, expires_at)
			VALUES ($1, $2, $3, $4, now() + make_interval(days => $5)) RETURNING id`,
			githubID, ci.HashToken(token), apps, channels, days).Scan(&id); err != nil {
			return err
		}
		return workflowAudit(ctx, tx, nil, githubID, "", "token_new",
			fmt.Sprintf("%d %s %s %dd", id, strings.Join(apps, ","), strings.Join(channels, ","), days))
	})
	return id, token, err
}

// RevokeToken revokes an API token.
func (d *DB) RevokeToken(ctx context.Context, id int64) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		var owner int64
		err := tx.QueryRow(ctx, `UPDATE api_tokens SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL RETURNING github_id`,
			id).Scan(&owner)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReviewNotFound
		}
		if err != nil {
			return err
		}
		return workflowAudit(ctx, tx, nil, owner, "", "token_revoke", strconv.FormatInt(id, 10))
	})
}
