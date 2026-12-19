// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

func TestMigratePreservesExistingCatalogue(t *testing.T) {
	ctx, database := workflowTestDB(t)

	baseline, err := migrations.ReadFile("migrations/001_catalogue.sql")
	if err != nil {
		t.Fatal(err)
	}
	err = pgx.BeginFunc(ctx, database.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, string(baseline)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			CREATE TABLE schema_migrations (version integer PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());
			INSERT INTO schema_migrations (version) VALUES (1);
			INSERT INTO developers VALUES ('old-developer', 'Old Developer');
			INSERT INTO categories VALUES ('old-category', 'Old Category', 'app');
			INSERT INTO blobs (sha256, mime, size, width, height)
				VALUES (repeat('b', 64), 'image/png', 100, 10, 10);
			INSERT INTO apps (id, developer_id, platform, kind, category_id, icon, status)
				VALUES ('old-app', 'old-developer', 's60', 'app', 'old-category', repeat('b', 64), 'listed');
			INSERT INTO app_texts (app_id, lang, name, caption, summary, description)
				VALUES ('old-app', 'en', 'Old App', 'Old App', 'Previously published', '');
			INSERT INTO collections VALUES ('old-collection', 'Old Collection', 0);
			INSERT INTO collection_apps (collection_id, app_id, position)
				VALUES ('old-collection', 'old-app', 0);
		`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	checkMigrationFromST1(t, ctx, database)
}

func workflowTestDB(t *testing.T) (context.Context, *DB) {
	t.Helper()
	if testing.Short() {
		t.Skip("requires Docker for PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "postgres:17",
			ExposedPorts: []string{"5432/tcp"},
			Env:          map[string]string{"POSTGRES_PASSWORD": "store-test-password"},
			WaitingFor: wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).WithStartupTimeout(90 * time.Second),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, container)
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := container.Endpoint(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	database, err := Open(ctx, "postgres://postgres:store-test-password@"+endpoint+"/postgres?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(database.Close)
	return ctx, database
}

func checkMigrationFromST1(t *testing.T, ctx context.Context, database *DB) {
	t.Helper()
	classicSchema, err := migrations.ReadFile("migrations/002_classic_releases.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.pool.Exec(ctx, string(classicSchema)+"\nINSERT INTO schema_migrations (version) VALUES (2);"); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	packageSHA := strings.Repeat("a", 64)
	previousListing := catalog.Listing{ID: "z-old-release"}
	// Write the release as an ST1 server did, on the ST1 schema: later imports need later columns.
	approval, err := catalog.SignApproval(key, catalog.ApprovalRecord{ID: 1, AppID: previousListing.ID, UID: 0xe0009001,
		Vendor: "Original Vendor", Version: "1.0.0", Code: 1, Format: "sis", SHA256: packageSHA, Size: 1024})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.pool.Exec(ctx, `
		INSERT INTO apps (id, developer_id, platform, kind, category_id, status, package_uid, package_vendor)
			VALUES ('z-old-release', 'old-developer', 's60', 'app', 'old-category', 'listed', 3758133249, 'Original Vendor');
		INSERT INTO app_texts (app_id, lang, name, caption, summary, description)
			VALUES ('z-old-release', 'en', 'Original release', '', '', '');
		INSERT INTO package_blobs (sha256, size) VALUES (repeat('a', 64), 1024);`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.pool.Exec(ctx, `INSERT INTO releases (app_id, code, major, minor, build, format, sha256,
		controller, requested_caps, provenance, licence, redistribution_proof, approver, notes, status,
		approval_payload, approval_signature)
		VALUES ('z-old-release', 1, 1, 0, 0, 'sis', repeat('a', 64), '{}', '{}', 'source', 'MIT',
		'original permission', 'operator', '', 'approved', $1, $2)`, approval.Payload, approval.Signature); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := database.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}

	index, err := database.Index(ctx, catalog.Target{ABI: "e32-aarch32"})
	if err != nil {
		t.Fatal(err)
	}
	if len(index) != 2 || index[0].ID != "old-app" || index[0].Name != "Old App" ||
		index[0].Summary != "Previously published" || index[0].Icon == nil ||
		index[0].UID != nil || index[0].Version != nil || index[0].SHA256 != nil {
		t.Fatalf("existing app changed during upgrade: %+v", index)
	}
	detail, err := database.Detail(ctx, "old-app", "")
	if err != nil {
		t.Fatal(err)
	}
	if detail.Developer.ID != "old-developer" || detail.Texts["en"].Name != "Old App" ||
		detail.Releases == nil || len(detail.Releases) != 0 {
		t.Fatalf("unexpected upgraded detail: %+v", detail)
	}
	featured, err := database.Featured(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(featured.Collections) != 1 || len(featured.Collections[0].Apps) != 1 || featured.Collections[0].Apps[0].ID != "old-app" {
		t.Fatalf("existing collection changed during upgrade: %+v", featured)
	}
	media, err := database.PublishedMedia(ctx, *index[0].Icon)
	if err != nil || media.Width != 10 || media.Size != 100 {
		t.Fatalf("existing media changed during upgrade: %+v, %v", media, err)
	}
	withRelease, err := database.Detail(ctx, previousListing.ID, "")
	if err != nil || len(withRelease.Releases) != 1 {
		t.Fatalf("existing release changed during upgrade: %+v, %v", withRelease, err)
	}
	release := withRelease.Releases[0]
	if release.SHA256 != packageSHA || release.Code != 1 || release.Version != "1.0.0" ||
		!ed25519.Verify(key.Public().(ed25519.PublicKey), append([]byte(catalog.ApprovalDomain), release.Approval.Payload...), release.Approval.Signature) {
		t.Fatalf("existing approval changed during upgrade: %+v", release)
	}
	var count int
	if err := database.pool.QueryRow(ctx, "SELECT count(*) FROM schema_migrations").Scan(&count); err != nil || count != 14 {
		t.Fatalf("schema_migrations has %d entries, want 14: %v", count, err)
	}
}
