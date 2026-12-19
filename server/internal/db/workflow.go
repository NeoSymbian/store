// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	stagingLock = importLock + 1
	maxDrafts   = 10
	historySize = 100
)

var (
	ErrReviewNotFound = errors.New("submission not found")
	ErrReviewConflict = errors.New("submission changed or conflicts with the current catalogue")
	ErrReviewInvalid  = errors.New("invalid submission")
	ErrReviewQuota    = errors.New("submission quota reached")
	reviewSlug        = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
)

type ReviewStorage interface {
	Get(context.Context, string) (io.ReadCloser, error)
	EnsureBucket(context.Context) error
	PutStaged(context.Context, string, catalog.Media, io.Reader) error
	PromoteStaged(context.Context, string, catalog.Media) error
	RemoveStaged(context.Context, string) error
}

type Workflow struct {
	db      *DB
	storage ReviewStorage
	key     ed25519.PrivateKey
	uploads chan struct{}
	artwork chan struct{}
	// CI uploads an hour per app and a day per developer (NS19).
	ciLimits [2]int
}

func NewWorkflow(database *DB, storage ReviewStorage, key ed25519.PrivateKey) *Workflow {
	return &Workflow{db: database, storage: storage, key: key, uploads: make(chan struct{}, 2), artwork: make(chan struct{}, 1),
		ciLimits: [2]int{30, 200}}
}

type ListingEdit struct {
	Name, Summary, Description, Category, Kind, Licence, SourceURL string
}

type SISInput struct {
	Source, Licence, Notes string
	Proof                  []byte
}

type Submission struct {
	ID, OwnerID                          int64
	OwnerLogin, Slug, Status, ReviewNote string
	Listing                              ListingEdit
	Media                                map[string]catalog.Media
	Release                              *catalog.PreparedRelease
	PreviousCapabilities                 []string
	BaseListed, HasRelease               bool
	CreatedAt, UpdatedAt                 time.Time
}

type attachment struct {
	Media  catalog.Media
	Staged bool
}

type reviewPayload struct {
	Listing              catalog.Listing
	Objects              map[string]attachment
	Release              *catalog.PreparedRelease
	PreviousCapabilities []string
	BaseListed           bool
	HasRelease           bool
}

type workflowRow struct {
	Submission
	base    string
	payload reviewPayload
}

const workflowColumns = "id, owner_id, owner_login, slug, status, review_note, created_at, updated_at, base_revision"

func scanWorkflow(row pgx.Row) (workflowRow, error) {
	var item workflowRow
	err := row.Scan(&item.ID, &item.OwnerID, &item.OwnerLogin, &item.Slug, &item.Status, &item.ReviewNote,
		&item.CreatedAt, &item.UpdatedAt, &item.base, &item.payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return workflowRow{}, ErrReviewNotFound
	}
	if err != nil {
		return workflowRow{}, err
	}
	item.Listing = item.payload.editor()
	item.Release = item.payload.Release
	item.HasRelease = item.payload.HasRelease || item.Release != nil
	item.PreviousCapabilities = item.payload.PreviousCapabilities
	item.BaseListed = item.payload.BaseListed
	item.Media = make(map[string]catalog.Media, len(item.payload.Objects))
	for slot, object := range item.payload.Objects {
		item.Media[slot] = object.Media
	}
	return item, nil
}

func (p reviewPayload) editor() ListingEdit {
	app := p.Listing
	t := app.Texts["en"]
	if t.Name == "" {
		// Existing listings can have no English translation.
		var first string
		for lang := range app.Texts {
			if first == "" || lang < first {
				first = lang
			}
		}
		t = app.Texts[first]
	}
	return ListingEdit{t.Name, t.Summary, t.Description, app.Category, app.Kind, app.Licence, app.SourceURL}
}

func (w *Workflow) list(ctx context.Context, query string, args ...any) ([]Submission, error) {
	rows, err := w.db.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Submission, error) {
		item, err := scanWorkflow(row)
		return item.Submission, err
	})
}

// queueProjection keeps a list row small: no artwork, and the release without its metadata and private proof.
const queueProjection = `payload - 'Release' - 'Objects' ||
	jsonb_build_object('HasRelease', COALESCE(payload->'Release' <> 'null'::jsonb, false),
		'Release', CASE WHEN jsonb_typeof(payload->'Release') = 'object'
			THEN (payload->'Release') - 'Metadata' - 'Proof' ELSE 'null'::jsonb END)`

func (w *Workflow) Mine(ctx context.Context, githubID int64) ([]Submission, error) {
	return w.list(ctx, `SELECT `+workflowColumns+`, `+queueProjection+` FROM st2_submissions
		WHERE owner_id = $1 AND status <> 'discarded' ORDER BY id DESC LIMIT $2`, githubID, historySize)
}

func (w *Workflow) Queue(ctx context.Context) ([]Submission, error) {
	return w.list(ctx, `SELECT `+workflowColumns+`, `+queueProjection+` FROM st2_submissions
		WHERE status = 'pending' ORDER BY id LIMIT $1`, historySize)
}

// OwnedApps lists a developer's live apps with their newest release, Dev included: an app with only Dev releases
// (a CI upload, NS19) stays on the list.
func (w *Workflow) OwnedApps(ctx context.Context, githubID int64) ([]catalog.Summary, error) {
	rows, err := w.db.pool.Query(ctx, `SELECT `+summaryColumns+` FROM app_summaries($2, '', 'dev', NULL,
			ARRAY(SELECT app_id FROM st2_app_owners WHERE github_id = $1)) s
		JOIN st2_app_owners o ON o.app_id = s.id
		JOIN apps a ON a.id = s.id AND a.developer_id = o.developer_id
		WHERE o.github_id = $1 ORDER BY s.id`, githubID, catalog.DefaultABI)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanSummary)
}

func (w *Workflow) Get(ctx context.Context, githubID int64, admin bool, id int64) (Submission, error) {
	item, err := w.get(ctx, githubID, admin, id)
	return item.Submission, err
}

func (w *Workflow) get(ctx context.Context, githubID int64, admin bool, id int64) (workflowRow, error) {
	return scanWorkflow(w.db.pool.QueryRow(ctx, `SELECT `+workflowColumns+`, payload
		FROM st2_submissions WHERE id = $1 AND status <> 'discarded'
		AND (owner_id = $2 OR ($3 AND status <> 'draft'))`, id, githubID, admin))
}

func workflowLock(ctx context.Context, tx pgx.Tx, key int64) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", key)
	return err
}

func workflowError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && (pgErr.Code == "23505" || pgErr.Code == "23503") {
		return ErrReviewConflict
	}
	return err
}

func workflowAudit(ctx context.Context, tx pgx.Tx, id *int64, actor int64, slug, action, note string) error {
	_, err := tx.Exec(ctx, `INSERT INTO st2_audit (revision_id, actor_id, app_id, action, note)
		VALUES ($1, $2, $3, $4, $5)`, id, actor, slug, action, note)
	return err
}

func (w *Workflow) BindApp(ctx context.Context, owner, githubID int64, slug string) error {
	if owner <= 0 || githubID <= 0 || !validReviewSlug(slug) {
		return ErrReviewInvalid
	}
	return pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		if err := workflowLock(ctx, tx, importLock); err != nil {
			return err
		}
		var signedIn bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM console_accounts WHERE github_id = $1)", githubID).Scan(&signedIn); err != nil {
			return err
		}
		if !signedIn {
			return fmt.Errorf("%w: the target GitHub account must sign in first", ErrReviewInvalid)
		}
		tag, err := tx.Exec(ctx, `INSERT INTO st2_app_owners (app_id, developer_id, github_id)
			SELECT id, developer_id, $2 FROM apps WHERE id = $1 AND platform IN ('s60', 'neo')
			ON CONFLICT (app_id) DO UPDATE SET developer_id = EXCLUDED.developer_id, github_id = EXCLUDED.github_id`, slug, githubID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrReviewNotFound
		}
		return workflowAudit(ctx, tx, nil, owner, slug, "bind", strconv.FormatInt(githubID, 10))
	})
}

func validReviewSlug(slug string) bool { return len(slug) <= 64 && reviewSlug.MatchString(slug) }

func (w *Workflow) CreateDraft(ctx context.Context, githubID int64, login, slug string) (int64, error) {
	if githubID <= 0 || strings.TrimSpace(login) == "" || len(login) > 100 || !validReviewSlug(slug) {
		return 0, ErrReviewInvalid
	}
	var id int64
	err := pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		if err := workflowLock(ctx, tx, importLock); err != nil {
			return err
		}
		latest, err := currentWorkflowBase(ctx, tx, slug, githubID)
		if err != nil {
			return err
		}
		payload, err := loadListing(ctx, tx, slug, githubID, latest)
		if err != nil {
			return err
		}
		id, err = insertDraft(ctx, tx, githubID, login, slug, latest.revision, payload, nil)
		return err
	})
	return id, workflowError(err)
}

func insertDraft(ctx context.Context, tx pgx.Tx, owner int64, login, slug, base string, payload reviewPayload, prior *int64) (int64, error) {
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM st2_submissions WHERE owner_id = $1 AND status IN ('draft','pending')`, owner).Scan(&count); err != nil {
		return 0, err
	}
	if count >= maxDrafts {
		return 0, ErrReviewQuota
	}
	var id int64
	err := tx.QueryRow(ctx, `INSERT INTO st2_submissions (owner_id, owner_login, slug, status, base_revision, payload, supersedes)
		VALUES ($1,$2,$3,'draft',$4,$5,$6) RETURNING id`, owner, login, slug, base, payload, prior).Scan(&id)
	if err != nil {
		return 0, err
	}
	action := "draft"
	if prior != nil {
		action = "revise"
	}
	return id, workflowAudit(ctx, tx, &id, owner, slug, action, "")
}

type catalogueBase struct {
	revision, developer, status, platform string
	uid                                   *uint32
	vendor                                *string
	version                               [3]uint32
	caps                                  []string
	hasRelease                            bool
}

func currentWorkflowBase(ctx context.Context, tx pgx.Tx, slug string, owner int64) (catalogueBase, error) {
	var b catalogueBase
	var githubID *int64
	err := tx.QueryRow(ctx, `
		SELECT encode(sha256(convert_to(jsonb_build_array(to_jsonb(a), d.name,
			(SELECT jsonb_agg(to_jsonb(t) ORDER BY t.lang) FROM app_texts t WHERE t.app_id = a.id),
			(SELECT jsonb_agg(to_jsonb(s) ORDER BY s.position) FROM screenshots s WHERE s.app_id = a.id),
			r.code, r.sha256)::text, 'UTF8')), 'hex'),
			a.developer_id, a.status, a.platform, o.github_id, a.package_uid, a.package_vendor,
			COALESCE(r.major, 0), COALESCE(r.minor, 0), COALESCE(r.build, 0), COALESCE(r.requested_caps, '{}'), r.code IS NOT NULL
		FROM apps a JOIN developers d ON d.id = a.developer_id
		LEFT JOIN st2_app_owners o ON o.app_id = a.id AND o.developer_id = a.developer_id
		LEFT JOIN LATERAL (SELECT code, sha256, major, minor, build, requested_caps FROM releases
			WHERE app_id = a.id ORDER BY code DESC LIMIT 1) r ON true WHERE a.id = $1`, slug).
		Scan(&b.revision, &b.developer, &b.status, &b.platform, &githubID, &b.uid, &b.vendor,
			&b.version[0], &b.version[1], &b.version[2], &b.caps, &b.hasRelease)
	if errors.Is(err, pgx.ErrNoRows) {
		return catalogueBase{}, nil
	}
	if err != nil {
		return catalogueBase{}, err
	}
	if githubID == nil || *githubID != owner {
		return catalogueBase{}, ErrReviewNotFound
	}
	return b, nil
}

func loadListing(ctx context.Context, tx pgx.Tx, slug string, owner int64, base catalogueBase) (reviewPayload, error) {
	app := catalog.Listing{ID: slug, DeveloperID: "gh-" + strconv.FormatInt(owner, 10), Platform: "s60", Kind: "app", Status: "listed", Texts: map[string]catalog.Text{}}
	p := reviewPayload{Listing: app, BaseListed: base.status == "listed", PreviousCapabilities: base.caps, Objects: map[string]attachment{}}
	if base.revision == "" {
		return p, nil
	}
	p.Listing.DeveloperID = base.developer
	p.Listing.Platform = base.platform
	if err := tx.QueryRow(ctx, "SELECT kind, category_id, licence, source_url FROM apps WHERE id = $1", slug).
		Scan(&p.Listing.Kind, &p.Listing.Category, &p.Listing.Licence, &p.Listing.SourceURL); err != nil {
		return reviewPayload{}, err
	}
	texts, err := translations(ctx, tx, slug)
	if err != nil {
		return reviewPayload{}, err
	}
	p.Listing.Texts = texts
	rows, err := tx.Query(ctx, `
		SELECT item.slot, b.sha256, b.mime, b.size, b.width, b.height
		FROM (
			SELECT 'icon' AS slot, icon AS sha FROM apps WHERE id = $1
			UNION ALL SELECT 'banner', banner FROM apps WHERE id = $1
			UNION ALL SELECT 'screenshot-' || row_number() OVER (ORDER BY position), blob_sha256 FROM screenshots WHERE app_id = $1
		) item JOIN blobs b ON b.sha256 = item.sha`, slug)
	if err != nil {
		return reviewPayload{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var slot string
		var media catalog.Media
		if err := rows.Scan(&slot, &media.SHA256, &media.MIME, &media.Size, &media.Width, &media.Height); err != nil {
			return reviewPayload{}, err
		}
		p.Objects[slot] = attachment{Media: media}
	}
	return p, rows.Err()
}

func lockDraft(ctx context.Context, tx pgx.Tx, owner, id int64) (workflowRow, error) {
	item, err := scanWorkflow(tx.QueryRow(ctx, `SELECT `+workflowColumns+`, payload
		FROM st2_submissions WHERE id = $1 AND owner_id = $2 AND status <> 'discarded' FOR UPDATE`, id, owner))
	if err == nil && item.Status != "draft" {
		return workflowRow{}, ErrReviewConflict
	}
	return item, err
}

func setPayload(ctx context.Context, tx pgx.Tx, row workflowRow) error {
	_, err := tx.Exec(ctx, "UPDATE st2_submissions SET payload = $2, updated_at = now() WHERE id = $1", row.ID, row.payload)
	return err
}

func (w *Workflow) SaveListing(ctx context.Context, githubID, id int64, input ListingEdit) error {
	if len(input.Name) > 120 || len(input.Summary) > 320 || len(input.Description) > 128<<10 ||
		len(input.Category) > 64 || len(input.Kind) > 4 || len(input.Licence) > 256 || len(input.SourceURL) > 2048 {
		return ErrReviewInvalid
	}
	return pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		item, err := lockDraft(ctx, tx, githubID, id)
		if err != nil {
			return err
		}
		app := &item.payload.Listing
		app.Category, app.Kind, app.Licence, app.SourceURL = input.Category, input.Kind, input.Licence, input.SourceURL
		if app.Texts == nil {
			app.Texts = map[string]catalog.Text{}
		}
		t := app.Texts["en"]
		t.Name, t.Summary, t.Description = input.Name, input.Summary, input.Description
		if t.Caption == "" {
			t.Caption = t.Name
		}
		for lang := range app.Texts {
			if lang != "en" && strings.EqualFold(lang, "en") {
				delete(app.Texts, lang)
			}
		}
		app.Texts["en"] = t
		if err := catalog.ValidateListing(*app); err != nil {
			return fmt.Errorf("%w: %s", ErrReviewInvalid, err)
		}
		return setPayload(ctx, tx, item)
	})
}

func (w *Workflow) Discard(ctx context.Context, githubID, id int64) error {
	return pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		item, err := lockDraft(ctx, tx, githubID, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE st2_submissions SET status = 'discarded', payload = '{}', updated_at = now() WHERE id = $1", id); err != nil {
			return err
		}
		return workflowAudit(ctx, tx, &id, githubID, item.Slug, "discard", "")
	})
}

func (w *Workflow) Revise(ctx context.Context, githubID, id int64) (int64, error) {
	var next int64
	err := pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		if err := workflowLock(ctx, tx, importLock); err != nil {
			return err
		}
		if err := workflowLock(ctx, tx, stagingLock); err != nil {
			return err
		}
		item, err := scanWorkflow(tx.QueryRow(ctx, `SELECT `+workflowColumns+`, payload
			FROM st2_submissions WHERE id = $1 AND owner_id = $2 FOR UPDATE`, id, githubID))
		if err != nil {
			return err
		}
		if item.Status != "rejected" && item.Status != "changes_requested" {
			return ErrReviewConflict
		}
		base, err := currentWorkflowBase(ctx, tx, item.Slug, githubID)
		if err != nil {
			return err
		}
		if base.revision != item.base {
			return fmt.Errorf("%w: open a new draft from the current listing", ErrReviewConflict)
		}
		if err := verifyAttachments(ctx, tx, item); err != nil {
			return err
		}
		next, err = insertDraft(ctx, tx, githubID, item.OwnerLogin, item.Slug, item.base, item.payload, &id)
		return err
	})
	return next, workflowError(err)
}

// Submit serializes with operator imports and accepts only the author's latest
// draft based on the current published listing.
func (w *Workflow) Submit(ctx context.Context, githubID, id int64) error {
	return w.submit(ctx, githubID, id, true, "")
}

// submit is Submit; limited applies the 20-a-day rate limit (the system developer's builds and CI uploads skip it,
// NS18/NS19). A CI upload's submit also writes its 'ci_upload' audit row with ciNote, which keeps it out of the count.
func (w *Workflow) submit(ctx context.Context, githubID, id int64, limited bool, ciNote string) error {
	err := pgx.BeginFunc(ctx, w.db.pool, func(tx pgx.Tx) error {
		if err := workflowLock(ctx, tx, importLock); err != nil {
			return err
		}
		item, err := lockDraft(ctx, tx, githubID, id)
		if err != nil {
			return err
		}
		if err := validateReview(ctx, tx, item); err != nil {
			return err
		}
		var submittedToday int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM st2_audit
			WHERE actor_id = $1 AND action = 'submit' AND created_at >= now() - interval '24 hours'
			AND NOT EXISTS (SELECT 1 FROM st2_audit c WHERE c.revision_id = st2_audit.revision_id AND c.action = 'ci_upload')`,
			githubID).Scan(&submittedToday); err != nil {
			return err
		}
		if limited && submittedToday >= 20 {
			return fmt.Errorf("%w: retry after the submission rate limit resets", ErrReviewQuota)
		}
		if _, err := tx.Exec(ctx, "UPDATE st2_submissions SET status = 'pending', updated_at = now() WHERE id = $1", id); err != nil {
			return err
		}
		if ciNote != "" {
			if err := workflowAudit(ctx, tx, &id, githubID, item.Slug, "ci_upload", ciNote); err != nil {
				return err
			}
		}
		return workflowAudit(ctx, tx, &id, githubID, item.Slug, "submit", "")
	})
	return workflowError(err)
}

func setDecision(ctx context.Context, tx pgx.Tx, row workflowRow, actor int64, status, note string) error {
	if _, err := tx.Exec(ctx, `UPDATE st2_submissions SET status = $2, review_note = $3, updated_at = now() WHERE id = $1`,
		row.ID, status, note); err != nil {
		return err
	}
	return workflowAudit(ctx, tx, &row.ID, actor, row.Slug, status, note)
}

// The console reaches developer keys, UID blocks and review moderation through the workflow.

func (w *Workflow) Keys(ctx context.Context, githubID int64) ([]DevKey, error) {
	return w.db.Keys(ctx, githubID)
}

func (w *Workflow) AddKey(ctx context.Context, githubID int64, pub []byte, label string) error {
	return w.db.AddKey(ctx, githubID, pub, label)
}

func (w *Workflow) RevokeKey(ctx context.Context, actor int64, admin bool, id int64) error {
	return w.db.RevokeKey(ctx, actor, admin, id)
}

func (w *Workflow) ReserveUIDs(ctx context.Context, githubID int64, another bool) (UIDRange, error) {
	return w.db.ReserveUIDs(ctx, githubID, another)
}

func (w *Workflow) UIDRanges(ctx context.Context, githubID int64) ([]UIDRange, error) {
	return w.db.UIDRanges(ctx, githubID)
}

func (w *Workflow) Reports(ctx context.Context) ([]catalog.Report, error) { return w.db.Reports(ctx) }

func (w *Workflow) SetRatingHidden(ctx context.Context, adminID int64, appID string, key []byte, hidden bool) error {
	return w.db.SetRatingHidden(ctx, adminID, appID, key, hidden)
}

func (w *Workflow) AppInstalls(ctx context.Context, githubID int64) (map[string]int64, error) {
	return w.db.AppInstalls(ctx, githubID)
}

func (w *Workflow) DeveloperReviews(ctx context.Context, githubID int64, app string, after *ReviewCursor) ([]OwnerReview, error) {
	return w.db.DeveloperReviews(ctx, githubID, app, after)
}

func (w *Workflow) Developers(ctx context.Context) ([]Developer, error) { return w.db.Developers(ctx) }

func (w *Workflow) Developer(ctx context.Context, githubID int64) (Developer, error) {
	return w.db.Developer(ctx, githubID)
}

func (w *Workflow) SetSuspended(ctx context.Context, adminID, githubID int64, suspended bool, note string) error {
	return w.db.SetSuspended(ctx, adminID, githubID, suspended, note)
}

func (w *Workflow) SetAdmin(ctx context.Context, ownerID, githubID int64, admin bool, note string) error {
	return w.db.SetAdmin(ctx, ownerID, githubID, admin, note)
}
