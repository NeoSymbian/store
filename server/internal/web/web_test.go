// SPDX-License-Identifier: Apache-2.0

package web

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/db"
)

type fakeCatalogue struct {
	results []catalog.Summary
	cats    []catalog.Category
	detail  catalog.Detail
	err     error
	query   string
	kind    string
	cat     string
	offset  int
	limit   int
}

func (f *fakeCatalogue) Browse(_ context.Context, query, kind, category string, offset, limit int) ([]catalog.Summary, error) {
	f.query, f.kind, f.cat, f.offset, f.limit = query, kind, category, offset, limit
	return f.results, nil
}

func (f *fakeCatalogue) Categories(context.Context) ([]catalog.Category, error) {
	return f.cats, nil
}

func (f *fakeCatalogue) Detail(context.Context, string) (catalog.Detail, error) {
	return f.detail, f.err
}

func TestBrowseValidatesFiltersAndLinksPages(t *testing.T) {
	repo := &fakeCatalogue{cats: []catalog.Category{{Slug: "tools", Name: "Tools", Kind: "app"}}}
	for i := 0; i < pageSize+1; i++ {
		repo.results = append(repo.results, catalog.Summary{ID: fmt.Sprintf("tool-%d", i), Name: fmt.Sprintf("Tool %d", i), Kind: "app", Platform: "s60"})
	}
	mux := http.NewServeMux()
	New(repo, nil).RegisterPublic(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/?q=debug&kind=app&cat=tools&page=2", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || repo.query != "debug" || repo.kind != "app" || repo.cat != "tools" || repo.offset != pageSize || repo.limit != pageSize+1 {
		t.Fatalf("browse status %d, query %#v", rec.Code, repo)
	}
	for _, text := range []string{"App catalogue", "Tool 23", `/?cat=tools&amp;kind=app&amp;q=debug`, `/?cat=tools&amp;kind=app&amp;page=3&amp;q=debug`} {
		if !strings.Contains(body, text) {
			t.Errorf("missing %q", text)
		}
	}
	if strings.Contains(body, "Tool 24") || strings.Contains(body, "Developer console") {
		t.Fatal("browser rendered a lookahead row or disabled console link")
	}
	for _, path := range []string{"/?kind=all", "/?cat=UPPER", "/?q=one&q=two", "/?page=-3", "/?page=99999999999999", "/?q=%FF"} {
		t.Run(path, func(t *testing.T) {
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			if response.Code != http.StatusBadRequest {
				t.Errorf("status %d, want 400", response.Code)
			}
		})
	}
}

func TestDetailRendersApprovedReleaseAndEscapesText(t *testing.T) {
	const packagePath = "/dl/d5a90db4801600b6f8073cb396620b4d198d13453948be6de500c49afbc40643"
	repo := &fakeCatalogue{
		detail: catalog.Detail{
			Summary:     catalog.Summary{ID: "neodebug", Name: "NeoDebug", Summary: "Crash & device diagnostics", Platform: "s60"},
			Developer:   catalog.Developer{Name: "NeoSymbian"},
			Texts:       map[string]catalog.Text{"en": {Description: "<script>ignored</script>"}, "hy": {Description: "other locale"}},
			SourceURL:   "https://github.com/NeoSymbian/store",
			Screenshots: []catalog.Media{{SHA256: "screen", Width: 240, Height: 320}},
			Releases:    []catalog.Release{{Version: "0.1.1", Download: packagePath, Notes: "Allowed notices", Size: 1390632}},
		},
	}
	mux := http.NewServeMux()
	New(repo, nil).RegisterPublic(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/apps/neodebug", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Security-Policy") == "" ||
		!strings.Contains(body, packagePath) || !strings.Contains(body, "Allowed notices") ||
		!strings.Contains(body, "<p>Crash &amp; device diagnostics</p>") ||
		!strings.Contains(body, "Screenshot 1") || !strings.Contains(body, "&lt;script&gt;ignored&lt;/script&gt;") ||
		strings.Contains(body, "<script>ignored") || strings.Contains(body, "other locale") {
		t.Fatalf("unexpected app detail (status %d): %s", rec.Code, body)
	}
	repo.err = catalog.ErrNotFound
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/apps/missing", nil))
	if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), packagePath) {
		t.Fatal("unpublished app detail is visible")
	}
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/index", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatal("website captured the existing API path")
	}
}

func TestConsoleViewsRenderPrivateFieldsAndReviewDiff(t *testing.T) {
	item := db.Submission{
		ID: 3, OwnerID: 9, OwnerLogin: "developer", Slug: "example", Status: "pending", BaseListed: true, HasRelease: true,
		Listing: db.ListingEdit{Name: "Example", Category: "tools", Kind: "app"},
		Release: &catalog.PreparedRelease{
			Metadata: []byte(`{"name":"Example package","install_type":"SA"}`), Capabilities: []string{"NetworkServices", "New"},
			Input: catalog.ReleaseInput{Licence: "MIT", Source: "build 123", Notes: "Public notes"},
			Proof: []byte("private <clearance>"),
		},
		PreviousCapabilities: []string{"NetworkServices", "Old"},
	}
	for _, entry := range []struct {
		view string
		data any
		want string
	}{
		{"dashboard", dashboardPage{Submissions: []db.Submission{item}}, "/console/submissions/3"},
		{"editor", editorPage{Submission: item, Artwork: artwork(item)}, "Screenshot 8"},
		{"release", item, "private &lt;clearance&gt;"},
		{"queue", []db.Submission{item}, "· Package release"},
		{"review", describeReview(item, true), "Example package"},
	} {
		t.Run(entry.view, func(t *testing.T) {
			rec := httptest.NewRecorder()
			render(rec, http.StatusOK, entry.view, page{Title: "Console", Login: "owner", CSRF: "example-token", Admin: true, Data: entry.data})
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), entry.want) {
				t.Fatalf("status %d, missing %q in %s", rec.Code, entry.want, rec.Body.String())
			}
			if entry.view == "review" {
				for _, wanted := range []string{"New", "Old", "private &lt;clearance&gt;", "example-token", "Approve"} {
					if !strings.Contains(rec.Body.String(), wanted) {
						t.Errorf("review missing %q", wanted)
					}
				}
			}
		})
	}
}

func TestReleasePartsPreservesEvidenceAndStreamsPackage(t *testing.T) {
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, field := range []struct{ name, value string }{
		{"source", "build provenance"}, {"licence", "MIT"}, {"notes", "redistribution notice"}, {"proof", "clearance"},
	} {
		if err := writer.WriteField(field.name, field.value); err != nil {
			t.Fatal(err)
		}
	}
	file, err := writer.CreateFormFile("file", "fixture.sis")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("SIS fixture")); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	input, part, err := releaseParts(multipart.NewReader(&body, writer.Boundary()))
	if err != nil {
		t.Fatal(err)
	}
	if input.Licence != "MIT" || string(input.Proof) != "clearance" || input.Notes != "redistribution notice" ||
		input.Source != "build provenance" || part.FileName() != "fixture.sis" {
		t.Fatalf("unexpected release fields %#v", input)
	}
	payload, err := io.ReadAll(part)
	if err != nil || string(payload) != "SIS fixture" {
		t.Fatalf("unexpected package %q: %v", payload, err)
	}
}

func TestBoundedUploadRejectsOversizeBeforeReader(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/console/submissions/3/release", strings.NewReader("too large"))
	rec := httptest.NewRecorder()
	multipartUpload(rec, req, 3, func(*multipart.Reader) error {
		t.Fatal("read oversized upload")
		return nil
	})
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("upload status %d", rec.Code)
	}
}
