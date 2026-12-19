// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/NeoSymbian/store/server/internal/api"
	"github.com/NeoSymbian/store/server/internal/blob"
	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const fixture = "fixtures/catalogue.json"

func TestCatalogueStack(t *testing.T) {
	if testing.Short() {
		t.Skip("requires Docker for PostgreSQL and MinIO")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Minute)
	defer cancel()

	postgres := startContainer(t, ctx, testcontainers.ContainerRequest{
		Image:        "postgres:17",
		ExposedPorts: []string{"5432/tcp"},
		Env: map[string]string{
			"POSTGRES_DB":       "neo_store",
			"POSTGRES_USER":     "neo_store",
			"POSTGRES_PASSWORD": "store-test-password",
		},
		WaitingFor: wait.ForLog("database system is ready to accept connections").
			WithOccurrence(2).WithStartupTimeout(90 * time.Second),
	}, nil)
	databaseURL := "postgres://neo_store:store-test-password@" + postgres + "/neo_store?sslmode=disable"
	repo, err := db.Open(ctx, databaseURL)
	check(t, err)
	t.Cleanup(repo.Close)
	check(t, repo.Migrate(ctx))
	check(t, repo.Migrate(ctx))

	var buildLog bytes.Buffer
	minioRequest := testcontainers.ContainerRequest{
		Image:        os.Getenv("STORE_TEST_MINIO_IMAGE"),
		ExposedPorts: []string{"9000/tcp"},
		Env: map[string]string{
			"MINIO_ROOT_USER":     "neo-store-test",
			"MINIO_ROOT_PASSWORD": "store-test-minio-secret",
		},
		WaitingFor: wait.ForHTTP("/minio/health/ready").WithPort("9000/tcp").
			WithStartupTimeout(90 * time.Second),
	}
	if minioRequest.Image == "" {
		minioRequest.FromDockerfile = testcontainers.FromDockerfile{
			Context:        ".",
			Dockerfile:     "Dockerfile.minio",
			BuildLogWriter: &buildLog,
		}
	}
	minio := startContainer(t, ctx, minioRequest, &buildLog)
	config := blob.Config{
		Endpoint:  minio,
		AccessKey: "neo-store-test",
		SecretKey: "store-test-minio-secret",
		Bucket:    "neostore",
	}
	blobs, err := blob.New(config)
	check(t, err)
	check(t, blobs.EnsureBucket(ctx))

	for range 2 {
		check(t, catalog.Import(ctx, repo, blobs, fixture))
	}
	publicKey, privateKey, err := ed25519.GenerateKey(nil)
	check(t, err)
	server := httptest.NewServer(api.New(repo, blobs, privateKey, api.Options{}))
	t.Cleanup(server.Close)
	client := &http.Client{Timeout: 10 * time.Second}

	identity := http.Header{"Accept-Encoding": {"identity"}}
	etag, initial := signedIndex(t, client, server.URL, identity, publicKey)
	if etag == "" {
		t.Fatal("signed index has no ETag")
	}
	gzipETag, decodedGzip := signedIndex(t, client, server.URL, http.Header{"Accept-Encoding": {"gzip"}}, publicKey)
	if gzipETag != etag || !bytes.Equal(decodedGzip, initial) {
		t.Fatal("index identity and gzip representations differ")
	}
	header, body := request(t, client, server.URL+"/v1/index", http.Header{
		"Accept-Encoding": {"gzip"},
		"If-None-Match":   {etag},
	}, http.StatusNotModified)
	if header.Get("ETag") != etag || len(body) != 0 {
		t.Fatal("conditional index did not return the matching ETag and an empty body")
	}
	wantIDs := []string{"daymark", "pixel-orbit", "signal-pocket"}
	assertIDs(t, decode[[]catalog.Summary](t, initial), wantIDs)
	for _, app := range decode[[]map[string]json.RawMessage](t, initial) {
		for _, field := range []string{"key", "uid", "rating", "version", "code", "size", "sha256"} {
			if string(app[field]) != "null" {
				t.Fatalf("metadata-only index field %q = %s, want null", field, app[field])
			}
		}
	}

	_, body = request(t, client, server.URL+"/v1/apps/daymark", identity, http.StatusOK)
	detail := decode[catalog.Detail](t, body)
	if detail.Developer.ID != "sample-studio" || detail.Developer.Name == "" || detail.Texts["en"].Name == "" {
		t.Fatalf("missing developer or localized text: %+v", detail)
	}
	rawDetail := decode[map[string]json.RawMessage](t, body)
	for _, field := range []string{"releases", "caps", "top_reviews"} {
		if string(rawDetail[field]) != "[]" {
			t.Fatalf("metadata-only detail field %q = %s, want []", field, rawDetail[field])
		}
	}
	if string(rawDetail["rating_histogram"]) != "[0,0,0,0,0]" {
		t.Fatalf("unrated histogram = %s, want five zeros", rawDetail["rating_histogram"])
	}

	fixtureBytes, err := os.ReadFile(fixture)
	check(t, err)
	manifest := decode[catalog.Manifest](t, fixtureBytes)
	_, body = request(t, client, server.URL+"/v1/featured", identity, http.StatusOK)
	featured := decode[catalog.Featured](t, body)
	bannerApps := make([]string, 0, len(featured.Banners))
	for _, banner := range featured.Banners {
		bannerApps = append(bannerApps, banner.AppID)
	}
	if !slices.Equal(bannerApps, []string{"daymark", "pixel-orbit"}) {
		t.Fatalf("featured banners = %v", bannerApps)
	}
	if len(featured.Collections) != 2 || featured.Collections[0].Slug != "new-for-neosymbian" || featured.Collections[1].Slug != "classic-s60" {
		t.Fatalf("featured collections = %+v", featured.Collections)
	}
	assertIDs(t, featured.Collections[0].Apps, manifest.Collections[0].Apps)
	assertIDs(t, featured.Collections[1].Apps, manifest.Collections[1].Apps)
	_, body = request(t, client, server.URL+"/v1/categories", identity, http.StatusOK)
	if len(decode[[]catalog.Category](t, body)) != len(manifest.Categories) {
		t.Fatalf("categories differ from the manifest: %s", body)
	}

	// Import a name hit, a weaker description hit and public/private media.
	dir := t.TempDir()
	pixel := color.NRGBA{R: 0xff, B: 0xff, A: 0xa0}
	iconHash := writeImage(t, dir, "icon.png", pixel)
	draftHash := writeImage(t, dir, "private.png", color.NRGBA{R: 1, A: 0xff})
	daymark := appIn(t, &manifest, "daymark")
	daymark.Icon = "icon.png"
	daymark.Screenshots = []string{"icon.png"}
	manifest.Banners[0].Image = "icon.png"
	manifest.Collections[1].Apps = []string{"pixel-orbit"}
	text := daymark.Texts["en"]
	text.Name = "Daymark Calendar"
	daymark.Texts["en"] = text
	signal := appIn(t, &manifest, "signal-pocket")
	text = signal.Texts["en"]
	text.Description = "Companion for Daymark."
	signal.Texts["en"] = text
	draft := *daymark
	draft.ID, draft.Status, draft.Icon = "private-draft", "draft", "private.png"
	manifest.Apps = append(manifest.Apps, draft)
	manifest.Apps = slices.DeleteFunc(manifest.Apps, func(app catalog.Listing) bool { return app.ID == "pixel-orbit" })
	manifestPath := writeManifest(t, dir, manifest)
	check(t, catalog.Import(ctx, repo, blobs, manifestPath))

	newETag, changed := signedIndex(t, client, server.URL, identity, publicKey)
	if newETag == etag || bytes.Equal(changed, initial) {
		t.Fatal("edited listing did not change the signed index")
	}
	assertIDs(t, decode[[]catalog.Summary](t, changed), wantIDs)
	_, body = request(t, client, server.URL+"/v1/search?q=daymark", identity, http.StatusOK)
	assertIDs(t, decode[[]catalog.Summary](t, body), []string{"daymark", "signal-pocket"})
	_, body = request(t, client, server.URL+"/v1/search?q=", identity, http.StatusOK)
	assertIDs(t, decode[[]catalog.Summary](t, body), nil)
	request(t, client, server.URL+"/v1/apps/private-draft", identity, http.StatusNotFound)
	request(t, client, server.URL+"/img/"+draftHash, identity, http.StatusNotFound)
	request(t, client, server.URL+"/img/"+iconHash+"?w=-1", identity, http.StatusBadRequest)
	request(t, client, "http://"+minio+"/"+config.Bucket+"/"+iconHash, identity, http.StatusForbidden)

	_, body = request(t, client, server.URL+"/v1/apps/daymark", identity, http.StatusOK)
	detail = decode[catalog.Detail](t, body)
	if len(detail.Screenshots) != 1 || detail.Screenshots[0].SHA256 != iconHash {
		t.Fatalf("screenshot metadata = %+v", detail.Screenshots)
	}
	_, body = request(t, client, server.URL+"/v1/featured", identity, http.StatusOK)
	if featured = decode[catalog.Featured](t, body); featured.Banners[0].Image != iconHash {
		t.Fatalf("featured banner does not refer to the uploaded image: %+v", featured.Banners[0])
	}
	assertIDs(t, featured.Collections[1].Apps, []string{"pixel-orbit"})
	for _, width := range []int{192, 128} {
		resize := server.URL + "/img/" + iconHash + "?w=" + strconv.Itoa(width)
		_, pngBytes := request(t, client, resize+"&fmt=png", identity, http.StatusOK)
		pngImage, err := png.Decode(bytes.NewReader(pngBytes))
		check(t, err)
		height := width / 2
		if pngImage.Bounds().Size() != image.Pt(width, height) || color.NRGBAModel.Convert(pngImage.At(0, 0)) != pixel {
			t.Fatalf("wrong PNG at width %d: %v, %v", width, pngImage.Bounds(), pngImage.At(0, 0))
		}
		header, raw := request(t, client, resize+"&fmt=argb", identity, http.StatusOK)
		if header.Get("X-Neo-Width") != strconv.Itoa(width) || header.Get("X-Neo-Height") != strconv.Itoa(height) {
			t.Fatalf("wrong ARGB dimensions at width %d: %v", width, header)
		}
		if expected := bytes.Repeat([]byte{pixel.A, pixel.R, pixel.G, pixel.B}, width*height); !bytes.Equal(raw, expected) {
			t.Fatalf("wrong ARGB pixels at width %d", width)
		}
	}

	// A validation failure and an actual S3 upload failure both leave
	// the already-published catalogue byte-for-byte intact.
	daymark = appIn(t, &manifest, "daymark")
	status := daymark.Status
	daymark.Status = "invalid"
	if err := catalog.Import(ctx, repo, blobs, writeManifest(t, dir, manifest)); err == nil {
		t.Fatal("invalid listing was imported")
	}
	daymark.Status = status
	text = daymark.Texts["en"]
	text.Name = "Should Not Publish"
	daymark.Texts["en"] = text
	config.Bucket = "missing-bucket"
	unavailable, err := blob.New(config)
	check(t, err)
	failing := unavailableWrites{Store: blobs, writes: unavailable}
	if err := catalog.Import(ctx, repo, failing, writeManifest(t, dir, manifest)); err == nil {
		t.Fatal("import succeeded even though the media bucket does not exist")
	}
	originalCategory := daymark.Category
	daymark.Category = "arcade"
	if err := catalog.Import(ctx, repo, blobs, writeManifest(t, dir, manifest)); err == nil {
		t.Fatal("import succeeded despite a deferred category kind constraint")
	}
	daymark.Category = originalCategory
	afterETag, after := signedIndex(t, client, server.URL, identity, publicKey)
	if afterETag != newETag || !bytes.Equal(after, changed) {
		t.Fatal("failed import changed the published index")
	}

	featuredOnly := catalog.Manifest{
		Version:     1,
		Collections: manifest.Collections[1:],
		Banners:     manifest.Banners[1:],
	}
	check(t, catalog.Import(ctx, repo, blobs, writeManifest(t, dir, featuredOnly)))
	_, body = request(t, client, server.URL+"/v1/featured", identity, http.StatusOK)
	featured = decode[catalog.Featured](t, body)
	if len(featured.Banners) != 1 || featured.Banners[0].AppID != "pixel-orbit" ||
		len(featured.Collections) != 1 || featured.Collections[0].Slug != "classic-s60" {
		t.Fatalf("featured replacement left old entries: %s", body)
	}
	clearBanners := catalog.Manifest{Version: 1, Banners: []catalog.Banner{}}
	check(t, catalog.Import(ctx, repo, blobs, writeManifest(t, dir, clearBanners)))
	_, body = request(t, client, server.URL+"/v1/featured", identity, http.StatusOK)
	featured = decode[catalog.Featured](t, body)
	if len(featured.Banners) != 0 || len(featured.Collections) != 1 {
		t.Fatalf("clearing banners changed unexpected featured data: %s", body)
	}
	afterETag, after = signedIndex(t, client, server.URL, identity, publicKey)
	if afterETag != newETag || !bytes.Equal(after, changed) {
		t.Fatal("featured-only import changed the published index")
	}
	checkClassicRelease(t, ctx, repo, blobs, client, server.URL, privateKey)
	checkWebPublication(t, ctx, repo, blobs, privateKey)
	checkNPKAndRatings(t, ctx, repo, blobs, privateKey)
	checkSystemChannels(t, ctx, repo, blobs, privateKey)
	checkCIPublishing(t, ctx, repo, blobs, privateKey, databaseURL)
	checkClassicCatalogue(t, ctx, repo, blobs, privateKey)
}

// Use the real catalogue bucket for readiness, then send writes to a bucket
// that was never created so MinIO rejects the upload itself.
type unavailableWrites struct {
	*blob.Store
	writes *blob.Store
}

func (s unavailableWrites) Put(ctx context.Context, media catalog.Media, content io.Reader) error {
	return s.writes.Put(ctx, media, content)
}

func startContainer(t *testing.T, ctx context.Context, req testcontainers.ContainerRequest, buildLog *bytes.Buffer) string {
	t.Helper()
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: req,
		Started:          true,
	})
	testcontainers.CleanupContainer(t, container)
	if err != nil && buildLog != nil {
		t.Log(buildLog.String())
	}
	check(t, err)
	endpoint, err := container.Endpoint(ctx, "")
	check(t, err)
	return endpoint
}

func request(t *testing.T, client *http.Client, url string, header http.Header, expectedStatus int) (http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	check(t, err)
	if header != nil {
		req.Header = header.Clone()
	}
	resp, err := client.Do(req)
	check(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	check(t, err)
	if resp.StatusCode != expectedStatus {
		t.Fatalf("GET %s = %d, want %d: %s", url, resp.StatusCode, expectedStatus, body)
	}
	return resp.Header, body
}

func signedIndex(t *testing.T, client *http.Client, baseURL string, reqHeader http.Header, key ed25519.PublicKey) (string, []byte) {
	t.Helper()
	header, body := request(t, client, baseURL+"/v1/index", reqHeader, http.StatusOK)
	encoding := header.Get("Content-Encoding")
	if reqHeader.Get("Accept-Encoding") == "gzip" {
		if encoding != "gzip" {
			t.Fatalf("index encoding = %q, want gzip", encoding)
		}
		reader, err := gzip.NewReader(bytes.NewReader(body))
		check(t, err)
		defer reader.Close()
		body, err = io.ReadAll(reader)
		check(t, err)
	} else if encoding != "" && encoding != "identity" {
		t.Fatalf("unexpected index encoding %q", encoding)
	}
	signature, err := base64.StdEncoding.DecodeString(header.Get("X-Neo-Sig"))
	check(t, err)
	if !ed25519.Verify(key, body, signature) {
		t.Fatal("index signature is invalid")
	}
	return header.Get("ETag"), body
}

func writeImage(t *testing.T, dir, name string, pixel color.NRGBA) string {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 2, 1))
	img.SetNRGBA(0, 0, pixel)
	img.SetNRGBA(1, 0, pixel)
	var buf bytes.Buffer
	check(t, png.Encode(&buf, img))
	check(t, os.WriteFile(filepath.Join(dir, name), buf.Bytes(), 0o600))
	hash := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(hash[:])
}

func writeManifest(t *testing.T, dir string, manifest catalog.Manifest) string {
	t.Helper()
	path := filepath.Join(dir, "catalogue.json")
	data, err := json.Marshal(manifest)
	check(t, err)
	check(t, os.WriteFile(path, data, 0o600))
	return path
}

func appIn(t *testing.T, manifest *catalog.Manifest, id string) *catalog.Listing {
	t.Helper()
	for i := range manifest.Apps {
		if manifest.Apps[i].ID == id {
			return &manifest.Apps[i]
		}
	}
	t.Fatalf("missing fixture app %s", id)
	return nil
}

func assertIDs(t *testing.T, apps []catalog.Summary, expected []string) {
	t.Helper()
	actual := make([]string, 0, len(apps))
	for _, app := range apps {
		actual = append(actual, app.ID)
	}
	if !slices.Equal(actual, expected) {
		t.Fatalf("app IDs = %v, want %v", actual, expected)
	}
}

func decode[T any](t *testing.T, body []byte) T {
	t.Helper()
	var result T
	if err := json.Unmarshal(body, &result); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return result
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
