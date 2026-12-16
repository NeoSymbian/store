// SPDX-License-Identifier: Apache-2.0

package db

import (
	"errors"
	"testing"

	"github.com/NeoSymbian/store/server/internal/catalog"
)

func TestReviewConcurrentDecisionAndInterveningCLIImport(t *testing.T) {
	ctx, database := workflowTestDB(t)
	requireWorkflow(t, database.Migrate(ctx))
	_, err := database.pool.Exec(ctx, "INSERT INTO console_accounts VALUES (100, 'developer'), (200, 'reviewer')")
	requireWorkflow(t, err)
	app := catalog.Listing{ID: "classic", DeveloperID: "legacy-owner", Platform: "s60", Kind: "app",
		Category: "tools", Status: "listed", Texts: map[string]catalog.Text{"en": {Name: "Classic"}}}
	manifest := catalog.Manifest{
		Developers: []catalog.Developer{{ID: app.DeveloperID, Name: "Legacy owner"}},
		Categories: []catalog.Category{{Slug: app.Category, Name: "Tools", Kind: app.Kind}},
		Apps:       []catalog.Listing{app},
	}
	requireWorkflow(t, database.Import(ctx, manifest, nil))
	workflow := NewWorkflow(database, nil, nil)
	if _, err := workflow.CreateDraft(ctx, 100, "developer", app.ID); !errors.Is(err, ErrReviewNotFound) {
		t.Fatalf("unbound listing was editable: %v", err)
	}
	requireWorkflow(t, workflow.BindApp(ctx, 200, 100, app.ID))

	edit := func(name string) int64 {
		t.Helper()
		id, err := workflow.CreateDraft(ctx, 100, "developer", app.ID)
		requireWorkflow(t, err)
		requireWorkflow(t, workflow.SaveListing(ctx, 100, id, ListingEdit{Name: name, Kind: app.Kind, Category: app.Category}))
		requireWorkflow(t, workflow.Submit(ctx, 100, id))
		return id
	}
	first := edit("Reviewed title")
	if _, err := workflow.Get(ctx, 300, false, first); !errors.Is(err, ErrReviewNotFound) {
		t.Fatalf("unrelated user read another developer's submitted revision: %v", err)
	}
	if err := workflow.SaveListing(ctx, 100, first, ListingEdit{}); !errors.Is(err, ErrReviewConflict) {
		t.Fatalf("submitted revision accepted edits: %v", err)
	}
	results := make(chan error, 2)
	for range 2 {
		go func() {
			results <- workflow.Decide(ctx, 200, "reviewer", first, "approve", "", nil)
		}()
	}
	a, b := <-results, <-results
	if !((a == nil && errors.Is(b, ErrReviewConflict)) || (b == nil && errors.Is(a, ErrReviewConflict))) {
		t.Fatalf("concurrent decisions should publish once: %v and %v", a, b)
	}
	published, err := database.Detail(ctx, app.ID, "")
	requireWorkflow(t, err)
	if published.Name != "Reviewed title" {
		t.Fatalf("review did not publish the listing edit: %+v", published)
	}

	stale := edit("Older revision")
	manifest.Apps[0].Texts["en"] = catalog.Text{Name: "Intervening import"}
	requireWorkflow(t, database.Import(ctx, manifest, nil))
	if err := workflow.Decide(ctx, 200, "reviewer", stale, "approve", "", nil); !errors.Is(err, ErrReviewConflict) {
		t.Fatalf("intervening CLI import did not invalidate approval: %v", err)
	}
	requireWorkflow(t, workflow.Decide(ctx, 200, "reviewer", stale, "changes", "Refresh your listing", nil))
	if _, err := workflow.Revise(ctx, 100, stale); !errors.Is(err, ErrReviewConflict) {
		t.Fatalf("stale resubmission should require a fresh draft: %v", err)
	}
	published, err = database.Detail(ctx, app.ID, "")
	requireWorkflow(t, err)
	if published.Name != "Intervening import" {
		t.Fatalf("stale publication overwrote the CLI import: %+v", published)
	}
	var approvals int
	if err := database.pool.QueryRow(ctx, "SELECT count(*) FROM st2_audit WHERE action = 'approved'").Scan(&approvals); err != nil || approvals != 1 {
		t.Fatalf("expected one audited approval, got %d: %v", approvals, err)
	}
	request := edit("Changes requested")
	requireWorkflow(t, workflow.Decide(ctx, 200, "reviewer", request, "changes", "Please update the title", nil))
	revised, err := workflow.Revise(ctx, 100, request)
	requireWorkflow(t, err)
	if revised == request {
		t.Fatal("revising a submission must create a new revision")
	}
	original, err := workflow.Get(ctx, 100, false, request)
	requireWorkflow(t, err)
	if original.Status != "changes_requested" || original.ReviewNote != "Please update the title" {
		t.Fatalf("prior review was lost: %+v", original)
	}
	requireWorkflow(t, workflow.SaveListing(ctx, 100, revised, ListingEdit{Name: "Updated title", Kind: app.Kind, Category: app.Category}))
	requireWorkflow(t, workflow.Submit(ctx, 100, revised))
	if err := workflow.Decide(ctx, 100, "developer", revised, "approve", "", nil); !errors.Is(err, ErrReviewInvalid) {
		t.Fatalf("self-approval succeeded without a note: %v", err)
	}
	requireWorkflow(t, workflow.Decide(ctx, 100, "developer", revised, "approve", "First-party update", nil))
}

func requireWorkflow(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestReviewStagingReservationAndQuota(t *testing.T) {
	ctx, database := workflowTestDB(t)
	requireWorkflow(t, database.Migrate(ctx))
	workflow := NewWorkflow(database, nil, nil)
	id, err := workflow.CreateDraft(ctx, 100, "developer", "fixture")
	requireWorkflow(t, err)
	reservation := catalog.Media{SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Size: accountStageBytes - 1}
	requireWorkflow(t, workflow.reserveStaged(ctx, 100, id, reservation))
	requireWorkflow(t, workflow.reserveStaged(ctx, 100, id, reservation))
	var ready bool
	requireWorkflow(t, database.pool.QueryRow(ctx, "SELECT ready FROM st2_staged_blobs WHERE owner_id = 100").Scan(&ready))
	if ready {
		t.Fatal("a reserved but unwritten object became accessible")
	}
	excess := catalog.Media{SHA256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Size: 2}
	if err := workflow.reserveStaged(ctx, 100, id, excess); !errors.Is(err, ErrReviewQuota) {
		t.Fatalf("reserved bytes did not count toward the per-account quota: %v", err)
	}
}
