// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/ed25519"
	"fmt"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/jackc/pgx/v5"
)

// Import atomically publishes a validated manifest after the caller has uploaded
// the original media. Complete listings replace all their text and screenshots.
// Omitted listings and featured sections are left in place.
func (d *DB) Import(ctx context.Context, m catalog.Manifest, media map[string]catalog.Media) error {
	return d.ImportReleases(ctx, m, media, nil, nil)
}

// ImportReleases commits the catalogue and approvals together after the caller
// has staged the original media and package objects in private storage.
func (d *DB) ImportReleases(ctx context.Context, m catalog.Manifest, media map[string]catalog.Media,
	releases map[string]catalog.PreparedRelease, key ed25519.PrivateKey,
) error {
	return pgx.BeginFunc(ctx, d.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", importLock); err != nil {
			return fmt.Errorf("lock catalogue import: %w", err)
		}
		if err := recordMedia(ctx, tx, media); err != nil {
			return err
		}
		for _, item := range m.Developers {
			if _, err := tx.Exec(ctx, `INSERT INTO developers (id, name) VALUES ($1, $2)
				ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name`, item.ID, item.Name); err != nil {
				return fmt.Errorf("import developer %q: %w", item.ID, err)
			}
		}
		for _, item := range m.Categories {
			if _, err := tx.Exec(ctx, `INSERT INTO categories (id, name, kind) VALUES ($1, $2, $3)
				ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, kind = EXCLUDED.kind`, item.Slug, item.Name, item.Kind); err != nil {
				return fmt.Errorf("import category %q: %w", item.Slug, err)
			}
		}
		for _, item := range m.Apps {
			release, publishingRelease := releases[item.ID]
			if err := importApp(ctx, tx, item, media, publishingRelease); err != nil {
				return fmt.Errorf("import app %q: %w", item.ID, err)
			}
			if publishingRelease {
				if err := importRelease(ctx, tx, item.ID, release, key); err != nil {
					return fmt.Errorf("import release for %q: %w", item.ID, err)
				}
			}
		}
		if m.Collections != nil {
			if _, err := tx.Exec(ctx, `DELETE FROM collections`); err != nil {
				return fmt.Errorf("replace featured collections: %w", err)
			}
		}
		for position, item := range m.Collections {
			if err := importCollection(ctx, tx, item, position); err != nil {
				return fmt.Errorf("import collection %q: %w", item.Slug, err)
			}
		}
		if m.Banners != nil {
			if _, err := tx.Exec(ctx, `DELETE FROM featured_banners`); err != nil {
				return fmt.Errorf("replace featured banners: %w", err)
			}
		}
		for position, item := range m.Banners {
			if _, err := tx.Exec(ctx, `INSERT INTO featured_banners (id, title, app_id, blob_sha256, position)
				VALUES ($1, $2, $3, NULLIF($4, ''), $5)`,
				item.Slug, item.Title, item.AppID, media[item.Image].SHA256, position); err != nil {
				return fmt.Errorf("import featured banner %q: %w", item.Slug, err)
			}
		}
		return nil
	})
}

func recordMedia(ctx context.Context, tx pgx.Tx, media map[string]catalog.Media) error {
	for _, item := range media {
		if _, err := tx.Exec(ctx, `INSERT INTO blobs (sha256, mime, size, width, height)
			VALUES ($1, $2, $3, $4, $5) ON CONFLICT (sha256) DO NOTHING`,
			item.SHA256, item.MIME, item.Size, item.Width, item.Height); err != nil {
			return fmt.Errorf("record media %q: %w", item.SHA256, err)
		}
	}
	return nil
}

func importApp(ctx context.Context, tx pgx.Tx, app catalog.Listing, media map[string]catalog.Media, publishingRelease bool) error {
	status := app.Status
	if status == "" {
		status = "listed"
	}
	result, err := tx.Exec(ctx, `INSERT INTO apps
		(id, developer_id, platform, kind, category_id, licence, source_url, icon, banner, status)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, ''), NULLIF($9, ''), $10)
		ON CONFLICT (id) DO UPDATE SET developer_id = EXCLUDED.developer_id, platform = EXCLUDED.platform,
		kind = EXCLUDED.kind, category_id = EXCLUDED.category_id, licence = EXCLUDED.licence,
		source_url = EXCLUDED.source_url, icon = EXCLUDED.icon, banner = EXCLUDED.banner,
		status = CASE WHEN apps.hidden THEN apps.status ELSE EXCLUDED.status END -- a hidden listing stays hidden (NS23)
		WHERE (apps.package_uid IS NULL AND NOT $11)
		   OR (apps.developer_id = EXCLUDED.developer_id AND apps.platform = EXCLUDED.platform)`,
		app.ID, app.DeveloperID, app.Platform, app.Kind, app.Category, app.Licence, app.SourceURL,
		media[app.Icon].SHA256, media[app.Banner].SHA256, status, publishingRelease)
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return fmt.Errorf("the developer and platform must stay the same when binding or updating a package release")
	}
	if _, err := tx.Exec(ctx, `DELETE FROM app_texts WHERE app_id = $1`, app.ID); err != nil {
		return err
	}
	for lang, translation := range app.Texts {
		if _, err := tx.Exec(ctx, `INSERT INTO app_texts (app_id, lang, name, caption, summary, description)
			VALUES ($1, $2, $3, $4, $5, $6)`, app.ID, lang, translation.Name, translation.Caption, translation.Summary, translation.Description); err != nil {
			return fmt.Errorf("replace text %q: %w", lang, err)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM screenshots WHERE app_id = $1`, app.ID); err != nil {
		return err
	}
	for position, image := range app.Screenshots {
		if _, err := tx.Exec(ctx, `INSERT INTO screenshots (app_id, position, blob_sha256) VALUES ($1, $2, $3)`,
			app.ID, position, media[image].SHA256); err != nil {
			return fmt.Errorf("replace screenshot %d: %w", position, err)
		}
	}
	return nil
}

func importCollection(ctx context.Context, tx pgx.Tx, collection catalog.Collection, position int) error {
	if _, err := tx.Exec(ctx, `INSERT INTO collections (id, name, position) VALUES ($1, $2, $3)`,
		collection.Slug, collection.Name, position); err != nil {
		return err
	}
	for position, id := range collection.Apps {
		if _, err := tx.Exec(ctx, `INSERT INTO collection_apps (collection_id, app_id, position) VALUES ($1, $2, $3)`,
			collection.Slug, id, position); err != nil {
			return fmt.Errorf("assign member %q: %w", id, err)
		}
	}
	return nil
}
