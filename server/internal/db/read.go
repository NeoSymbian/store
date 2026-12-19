// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"
	"strings"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/jackc/pgx/v5"
)

const summaryColumns = `s.id, s.name, s.summary, s.kind, s.platform, s.category, s.icon,
	s.package_uid, s.version, s.code, s.size, s.sha256, s.app_key, s.abi, s.format, s.rating, s.rating_count, s.channel, s.grade`

func summaryFields(s *catalog.Summary) []any {
	return []any{&s.ID, &s.Name, &s.Summary, &s.Kind, &s.Platform, &s.Category, &s.Icon,
		&s.UID, &s.Version, &s.Code, &s.Size, &s.SHA256, &s.Key, &s.ABI, &s.Format, &s.Rating, &s.RatingCount, &s.Channel, &s.Grade}
}

func scanSummary(row pgx.CollectableRow) (catalog.Summary, error) {
	var s catalog.Summary
	err := row.Scan(summaryFields(&s)...)
	return s, err
}

// Index lists every listed app with the newest release the target can run. With t.Tests it lists only those apps,
// with their Dev releases: the testers' entries the phone API merges into the cached index (ST19).
func (d *DB) Index(ctx context.Context, t catalog.Target) ([]catalog.Summary, error) {
	rows, err := d.pool.Query(ctx, `SELECT `+summaryColumns+` FROM app_summaries($1, $2, $3, $4, $5::text[]) s
		WHERE cardinality($5) = 0 OR s.id = ANY ($5) ORDER BY s.id COLLATE "C"`,
		t.ABI, t.Device, channel(t.Channel), t.Protocol, tests(t.Tests))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanSummary)
}

// Generation changes whenever the catalogue, a release or a rating changes (migration 005's triggers).
func (d *DB) Generation(ctx context.Context) (int64, error) {
	var generation int64
	err := d.pool.QueryRow(ctx, `SELECT generation FROM catalogue_state`).Scan(&generation)
	return generation, err
}

// Ping checks the database for /healthz.
func (d *DB) Ping(ctx context.Context) error { return d.pool.Ping(ctx) }

// channel maps anything but dev to stable.
func channel(c string) string {
	if c == catalog.ChannelDev {
		return c
	}
	return catalog.ChannelStable
}

// tests is a target's tester apps as a non-NULL array.
func tests(apps []string) []string {
	if apps == nil {
		return []string{}
	}
	return apps
}

// Detail is a listing with its approved releases; channel dev adds the Dev releases (NS18) of the apps dev_visible
// allows, and a tester of the app (ST19) sees them on any channel.
func (d *DB) Detail(ctx context.Context, id, ch string, testers ...string) (catalog.Detail, error) {
	detail := catalog.Detail{
		Releases:        []catalog.Release{},
		Capabilities:    []string{},
		RatingHistogram: []int{0, 0, 0, 0, 0},
		TopReviews:      []catalog.Review{},
	}
	err := pgx.BeginTxFunc(ctx, d.pool, readSnapshot, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+summaryColumns+`, a.licence, a.source_url, a.banner, d.id, d.name
			FROM app_summaries($3, '', $2, NULL, $4) s JOIN apps a ON a.id = s.id JOIN developers d ON d.id = a.developer_id
			WHERE s.id = $1`, id, channel(ch), catalog.DefaultABI, tests(testers))
		err := row.Scan(append(summaryFields(&detail.Summary), &detail.Licence, &detail.SourceURL, &detail.Banner,
			&detail.Developer.ID, &detail.Developer.Name)...)
		if errors.Is(err, pgx.ErrNoRows) {
			return catalog.ErrNotFound
		}
		if err != nil {
			return err
		}
		detail.Texts, err = translations(ctx, tx, id)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT b.sha256, b.mime, b.size, b.width, b.height
			FROM screenshots s JOIN blobs b ON b.sha256 = s.blob_sha256
			WHERE s.app_id = $1 ORDER BY s.position`, id)
		if err != nil {
			return err
		}
		detail.Screenshots, err = pgx.CollectRows(rows, pgx.RowToStructByPos[catalog.Media])
		if err != nil {
			return err
		}
		detail.Releases, err = listedReleases(ctx, tx, id, channel(ch), tests(testers))
		if err != nil {
			return err
		}
		if len(detail.Releases) > 0 {
			detail.Capabilities = detail.Releases[0].Capabilities
		}
		if detail.RatingHistogram, err = histogram(ctx, tx, id); err != nil {
			return err
		}
		detail.TopReviews, err = topReviews(ctx, tx, id)
		return err
	})
	return detail, err
}

func translations(ctx context.Context, tx pgx.Tx, id string) (map[string]catalog.Text, error) {
	rows, err := tx.Query(ctx, `SELECT lang, name, caption, summary, description FROM app_texts WHERE app_id = $1`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	texts := make(map[string]catalog.Text)
	for rows.Next() {
		var lang string
		var t catalog.Text
		if err := rows.Scan(&lang, &t.Name, &t.Caption, &t.Summary, &t.Description); err != nil {
			return nil, err
		}
		texts[lang] = t
	}
	return texts, rows.Err()
}

var readSnapshot = pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}

func (d *DB) Featured(ctx context.Context) (catalog.Featured, error) {
	var result catalog.Featured
	err := pgx.BeginTxFunc(ctx, d.pool, readSnapshot, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT b.id, b.title, b.app_id, COALESCE(b.blob_sha256, '')
			FROM featured_banners b JOIN listed_app_summaries s ON s.id = b.app_id
			ORDER BY b.position, b.id COLLATE "C"`)
		if err != nil {
			return err
		}
		result.Banners, err = pgx.CollectRows(rows, pgx.RowToStructByPos[catalog.Banner])
		if err != nil {
			return err
		}
		result.Collections, err = featuredCollections(ctx, tx)
		return err
	})
	return result, err
}

func featuredCollections(ctx context.Context, tx pgx.Tx) ([]catalog.FeaturedCollection, error) {
	rows, err := tx.Query(ctx, `SELECT id, name FROM collections ORDER BY position, id COLLATE "C"`)
	if err != nil {
		return nil, err
	}
	collections, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (catalog.FeaturedCollection, error) {
		item := catalog.FeaturedCollection{Apps: []catalog.Summary{}}
		err := row.Scan(&item.Slug, &item.Name)
		return item, err
	})
	if err != nil {
		return nil, err
	}
	bySlug := make(map[string]int, len(collections))
	for position, item := range collections {
		bySlug[item.Slug] = position
	}
	rows, err = tx.Query(ctx, `SELECT m.collection_id, `+summaryColumns+`
		FROM collection_apps m JOIN listed_app_summaries s ON s.id = m.app_id ORDER BY m.collection_id, m.position`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var slug string
		var app catalog.Summary
		if err := rows.Scan(append([]any{&slug}, summaryFields(&app)...)...); err != nil {
			return nil, err
		}
		item := &collections[bySlug[slug]]
		item.Apps = append(item.Apps, app)
	}
	return collections, rows.Err()
}

func (d *DB) Categories(ctx context.Context) ([]catalog.Category, error) {
	rows, err := d.pool.Query(ctx, `SELECT id, name, kind FROM categories ORDER BY id COLLATE "C"`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[catalog.Category])
}

func (d *DB) Search(ctx context.Context, q string) ([]catalog.Summary, error) {
	if strings.TrimSpace(q) == "" {
		return []catalog.Summary{}, nil
	}
	rows, err := d.pool.Query(ctx, `WITH search AS (
		SELECT websearch_to_tsquery('simple', $1) AS terms
	), ranked AS (
		SELECT t.app_id, MAX(ts_rank(t.search_document, search.terms)) AS relevance
		FROM app_texts t CROSS JOIN search WHERE t.search_document @@ search.terms GROUP BY t.app_id
	)
	SELECT `+summaryColumns+` FROM ranked r JOIN listed_app_summaries s ON s.id = r.app_id
	ORDER BY r.relevance DESC, s.id COLLATE "C" LIMIT 50`, q)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanSummary)
}

func (d *DB) PublishedMedia(ctx context.Context, sha string) (catalog.Media, error) {
	media, err := scanMedia(d.pool.QueryRow(ctx, `SELECT b.sha256, b.mime, b.size, b.width, b.height
		FROM blobs b WHERE b.sha256 = $1 AND (
			EXISTS (SELECT 1 FROM apps a WHERE a.status = 'listed' AND (a.icon = b.sha256 OR a.banner = b.sha256)) OR
			EXISTS (SELECT 1 FROM screenshots s JOIN apps a ON a.id = s.app_id WHERE a.status = 'listed' AND s.blob_sha256 = b.sha256) OR
			EXISTS (SELECT 1 FROM featured_banners f JOIN apps a ON a.id = f.app_id WHERE a.status = 'listed' AND f.blob_sha256 = b.sha256)
		)`, sha))
	if errors.Is(err, pgx.ErrNoRows) {
		return catalog.Media{}, catalog.ErrNotFound
	}
	return media, err
}

func scanMedia(row pgx.Row) (catalog.Media, error) {
	var media catalog.Media
	err := row.Scan(&media.SHA256, &media.MIME, &media.Size, &media.Width, &media.Height)
	return media, err
}
