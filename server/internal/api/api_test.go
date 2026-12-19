// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/NeoSymbian/store/server/internal/catalog"
)

type testRepo struct {
	generation  int64
	abi, device string
	target      catalog.Target
	ratings     []catalog.Rating
	reports     int
	installed   []catalog.Installed
	apps        []catalog.Summary
	media       catalog.Media
	pkg         catalog.PackageDownload
	query       string
	search      int
	lookups     int
	counted     []string
	testers     []catalog.Summary
	codes       []string
}

func (r *testRepo) Index(_ context.Context, t catalog.Target) ([]catalog.Summary, error) {
	r.abi, r.device, r.target = t.ABI, t.Device, t
	if len(t.Tests) > 0 {
		return r.testers, nil
	}
	return r.apps, nil
}

// TestApps knows one code, ABCDEFGH, for the app "beta".
func (r *testRepo) TestApps(_ context.Context, codes []string) ([]string, error) {
	r.codes = append(r.codes, codes...)
	if slices.Contains(codes, "ABCDEFGH") {
		return []string{"beta"}, nil
	}
	return nil, nil
}

func (r *testRepo) Generation(context.Context) (int64, error) { return r.generation, nil }

func (r *testRepo) Ping(context.Context) error { return nil }

func (r *testRepo) Rate(_ context.Context, rating catalog.Rating) error {
	for _, old := range r.ratings {
		if string(old.PubKey) == string(rating.PubKey) && old.TS >= rating.TS {
			return catalog.ErrStale
		}
	}
	r.ratings = append(r.ratings, rating)
	return nil
}

func (r *testRepo) Report(context.Context, string, []byte, []byte, string) error {
	r.reports++
	return nil
}

func (r *testRepo) Reviews(_ context.Context, _, sort, _ string) (catalog.ReviewPage, error) {
	if sort != "" && sort != "new" {
		return catalog.ReviewPage{}, catalog.ErrBadCursor
	}
	return catalog.ReviewPage{Reviews: []catalog.Review{}}, nil
}

func (r *testRepo) Updates(_ context.Context, t catalog.Target, installed []catalog.Installed) ([]catalog.Update, error) {
	r.abi, r.device, r.target, r.installed = t.ABI, t.Device, t, installed
	return nil, nil
}

func (r *testRepo) Detail(_ context.Context, id, _ string, _ ...string) (catalog.Detail, error) {
	for _, app := range r.apps {
		if app.ID == id {
			return catalog.Detail{
				Summary:   app,
				Developer: catalog.Developer{ID: "test-studio", Name: "Test Studio"},
			}, nil
		}
	}
	return catalog.Detail{}, catalog.ErrNotFound
}

func (r *testRepo) Featured(context.Context) (catalog.Featured, error) {
	return catalog.Featured{}, nil
}

func (r *testRepo) Categories(context.Context) ([]catalog.Category, error) {
	return nil, nil
}

func (r *testRepo) Search(_ context.Context, query string) ([]catalog.Summary, error) {
	r.query = query
	r.search++
	return r.apps, nil
}

func (r *testRepo) PublishedMedia(_ context.Context, digest string) (catalog.Media, error) {
	if digest == r.media.SHA256 {
		return r.media, nil
	}
	return catalog.Media{}, catalog.ErrNotFound
}

func (r *testRepo) Download(_ context.Context, digest string) (catalog.PackageDownload, error) {
	r.lookups++
	if digest == r.pkg.SHA256 {
		return r.pkg, nil
	}
	return catalog.PackageDownload{}, catalog.ErrNotFound
}

func (r *testRepo) CountDownload(_ context.Context, digest string) error {
	r.counted = append(r.counted, digest)
	return nil
}

type testImages struct {
	body []byte
	gets int
}

func (b *testImages) Get(context.Context, string) (io.ReadCloser, error) {
	b.gets++
	return io.NopCloser(bytes.NewReader(b.body)), nil
}

func (b *testImages) OpenPackage(context.Context, string) (io.ReadSeekCloser, int64, error) {
	return nil, 0, errors.New("package object unavailable")
}

func request(t *testing.T, handler http.Handler, path string, headers map[string]string, status int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != status {
		t.Fatalf("%s status = %d, want %d: %s", path, response.Code, status, response.Body)
	}
	return response
}

func TestIndexSignatureAndConditionalGzip(t *testing.T) {
	repo := &testRepo{
		apps: []catalog.Summary{{ID: "example", Name: "Example", Kind: "app", Platform: "s60"}},
	}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	handler := New(repo, nil, key, Options{})
	plain := request(t, handler, "/v1/index", nil, http.StatusOK)
	signature := plain.Header().Get("X-Neo-Sig")
	etag := plain.Header().Get("ETag")
	digest := sha256.Sum256(plain.Body.Bytes())
	if etag != `W/"`+hex.EncodeToString(digest[:])+`"` {
		t.Fatalf("ETag = %q, want weak hash of plain body", etag)
	}
	decoded, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), plain.Body.Bytes(), decoded) {
		t.Fatal("X-Neo-Sig does not verify over the exact JSON bytes")
	}
	var index []catalog.Summary
	if err := json.Unmarshal(plain.Body.Bytes(), &index); err != nil || len(index) != 1 || index[0].ID != "example" {
		t.Fatalf("unexpected index body: %s", plain.Body)
	}
	for _, field := range []string{"key", "uid", "rating", "version", "code", "size", "sha256"} {
		if !strings.Contains(plain.Body.String(), `"`+field+`":null`) {
			t.Errorf("missing null metadata field %q", field)
		}
	}

	compressed := request(t, handler, "/v1/index", map[string]string{"Accept-Encoding": "gzip"}, http.StatusOK)
	if compressed.Header().Get("Content-Encoding") != "gzip" ||
		compressed.Header().Get("X-Neo-Sig") != signature ||
		compressed.Header().Get("ETag") != etag ||
		compressed.Header().Get("Vary") != "Accept-Encoding, X-Neo-Tests" ||
		plain.Header().Get("Vary") != "Accept-Encoding, X-Neo-Tests" {
		t.Fatalf("plain headers %v, gzip headers %v", plain.Header(), compressed.Header())
	}
	reader, err := gzip.NewReader(compressed.Body)
	if err != nil {
		t.Fatal(err)
	}
	inflated, err := io.ReadAll(reader)
	reader.Close()
	if err != nil || !bytes.Equal(inflated, plain.Body.Bytes()) {
		t.Fatalf("gzip body does not decode to the signed representation: %v", err)
	}

	fresh := request(t, handler, "/v1/index", map[string]string{
		"Accept-Encoding": "gzip",
		"If-None-Match":   `"unrelated,challenge", ` + strings.TrimPrefix(etag, "W/"),
	}, http.StatusNotModified)
	if fresh.Body.Len() != 0 || fresh.Header().Get("ETag") != etag ||
		fresh.Header().Get("Vary") != "Accept-Encoding, X-Neo-Tests" || fresh.Header().Get("X-Neo-Sig") != signature {
		t.Fatalf("unexpected conditional response: %s, headers %v", fresh.Body, fresh.Header())
	}

	identity := request(t, handler, "/v1/index", map[string]string{"Accept-Encoding": "*;q=1, gzip;q=0"}, http.StatusOK)
	if identity.Header().Get("Content-Encoding") != "" || identity.Body.String() != plain.Body.String() {
		t.Fatal("gzip;q=0 did not suppress compression")
	}
	request(t, handler, "/v1/index", map[string]string{"Accept-Encoding": "gzip;q=0, identity;q=0"}, http.StatusNotAcceptable)

	repo.apps[0].Name = "Updated"
	// The cache serves the same signed bytes until the catalogue generation changes.
	request(t, handler, "/v1/index", map[string]string{"If-None-Match": etag}, http.StatusNotModified)
	repo.generation++
	edited := request(t, handler, "/v1/index", map[string]string{"If-None-Match": etag}, http.StatusOK)
	if edited.Header().Get("ETag") == etag || edited.Header().Get("X-Neo-Sig") == signature {
		t.Fatal("index edit did not invalidate ETag and signature")
	}
}

func TestCatalogueResponses(t *testing.T) {
	repo := &testRepo{apps: []catalog.Summary{{ID: "app", Name: "App"}}}
	handler := New(repo, nil, nil, Options{})
	detail := request(t, handler, "/v1/apps/app", nil, http.StatusOK)
	var result map[string]json.RawMessage
	if err := json.Unmarshal(detail.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"screenshots", "releases", "caps", "rating_histogram", "top_reviews"} {
		if string(result[field]) != "[]" {
			t.Errorf("field %q = %s, want []", field, result[field])
		}
	}
	missing := request(t, handler, "/v1/apps/unpublished", nil, http.StatusNotFound)
	if missing.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("missing detail Content-Type = %q", missing.Header().Get("Content-Type"))
	}
	t.Run("empty list representations", func(t *testing.T) {
		empty := map[string]string{
			"/v1/search?q=+": "[]",
			"/v1/categories": "[]",
			"/v1/featured":   `{"banners":[],"collections":[]}`,
		}
		for path, want := range empty {
			response := request(t, handler, path, nil, http.StatusOK)
			if response.Body.String() != want {
				t.Errorf("%s body = %q, want %q", path, response.Body, want)
			}
		}
		if repo.search != 0 {
			t.Fatal("blank search queried the database")
		}
	})
	request(t, handler, "/v1/search?q=+A+tool+", nil, http.StatusOK)
	if repo.query != "A tool" || repo.search != 1 {
		t.Fatalf("database search calls = %d, query = %q", repo.search, repo.query)
	}
	request(t, handler, "/v1/search?q=%00", nil, http.StatusBadRequest)
	request(t, handler, "/v1/search?q=a&q=b", nil, http.StatusBadRequest)
}

func TestImageFormatsAndPublishedLookup(t *testing.T) {
	source := image.NewNRGBA(image.Rect(0, 0, 2, 1))
	source.SetNRGBA(0, 0, color.NRGBA{R: 7, G: 17, B: 27, A: 91})
	source.SetNRGBA(1, 0, color.NRGBA{R: 37, G: 47, B: 57, A: 255})
	var encoded bytes.Buffer
	if err := png.Encode(&encoded, source); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(encoded.Bytes())
	digest := hex.EncodeToString(hash[:])
	repo := &testRepo{media: catalog.Media{
		SHA256: digest, MIME: "image/png", Size: int64(encoded.Len()), Width: 2, Height: 1,
	}}
	blobs := &testImages{body: encoded.Bytes()}
	handler := New(repo, blobs, nil, Options{})
	path := "/img/" + digest

	raw := request(t, handler, path+"?fmt=argb", nil, http.StatusOK)
	if want := []byte{91, 7, 17, 27, 255, 37, 47, 57}; !bytes.Equal(raw.Body.Bytes(), want) {
		t.Fatalf("raw pixels = %v, want %v", raw.Body.Bytes(), want)
	}
	if raw.Header().Get("Content-Type") != "application/octet-stream" ||
		raw.Header().Get("X-Neo-Width") != "2" || raw.Header().Get("X-Neo-Height") != "1" {
		t.Fatalf("unexpected raw image headers: %v", raw.Header())
	}
	for _, width := range []int{128, 192} {
		sizedPath := path + "?w=" + strconv.Itoa(width)
		output := request(t, handler, sizedPath, nil, http.StatusOK)
		decoded, err := png.Decode(output.Body)
		if err != nil || decoded.Bounds().Dx() != width || decoded.Bounds().Dy() != width/2 ||
			output.Header().Get("Content-Type") != "image/png" ||
			output.Header().Get("X-Neo-Width") != strconv.Itoa(width) ||
			output.Header().Get("X-Neo-Height") != strconv.Itoa(width/2) {
			t.Fatalf("PNG for width %d: headers %v, err %v", width, output.Header(), err)
		}

		sizedRaw := request(t, handler, sizedPath+"&fmt=argb", nil, http.StatusOK)
		pixels := sizedRaw.Body.Bytes()
		if len(pixels) != width*(width/2)*4 {
			t.Fatalf("ARGB width %d has %d bytes", width, len(pixels))
		}
		for y := 0; y < width/2; y++ {
			for x := 0; x < width; x++ {
				pixel := color.NRGBAModel.Convert(decoded.At(x, y)).(color.NRGBA)
				offset := (y*width + x) * 4
				if !bytes.Equal(pixels[offset:offset+4], []byte{pixel.A, pixel.R, pixel.G, pixel.B}) {
					t.Fatalf("PNG and ARGB differ at width %d, pixel (%d,%d)", width, x, y)
				}
			}
		}
	}

	for _, query := range []string{"?w=5000", "?w=0", "?w=-1", "?fmt=jpeg", "?w=1&w=2"} {
		request(t, handler, path+query, nil, http.StatusBadRequest)
	}
	request(t, handler, "/img/"+strings.Repeat("0", 64), nil, http.StatusNotFound)
	request(t, handler, "/img/invalid-sha", nil, http.StatusNotFound)
	if blobs.gets != 5 {
		t.Fatalf("invalid or unpublished requests reached blob storage: %d reads", blobs.gets)
	}
	blobs.body = append(bytes.Clone(blobs.body), 0)
	request(t, handler, path, nil, http.StatusInternalServerError)
}

func TestTesterIndex(t *testing.T) {
	beta := func(code uint64) catalog.Summary { return catalog.Summary{ID: "beta", Name: "Beta", Code: &code} }
	repo := &testRepo{
		apps:    []catalog.Summary{{ID: "alpha"}, beta(1), {ID: "gamma"}},
		testers: []catalog.Summary{beta(2), {ID: "bravo"}},
	}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	handler := New(repo, nil, key, Options{})
	base := request(t, handler, "/v1/index", nil, http.StatusOK)
	// Malformed and unknown codes change nothing; lowercase codes are read as uppercase.
	same := request(t, handler, "/v1/index", map[string]string{TestsHeader: "nope, ZZZZZZZZ,,"}, http.StatusOK)
	if same.Body.String() != base.Body.String() || !slices.Equal(repo.codes, []string{"ZZZZZZZZ"}) {
		t.Fatalf("unknown codes: %s, sent %v", same.Body, repo.codes)
	}
	tester := request(t, handler, "/v1/index", map[string]string{TestsHeader: "abcdefgh, ABCDEFGH"}, http.StatusOK)
	var index []catalog.Summary
	if err := json.Unmarshal(tester.Body.Bytes(), &index); err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, app := range index {
		ids = append(ids, app.ID)
	}
	if !slices.Equal(ids, []string{"alpha", "beta", "bravo", "gamma"}) || *index[1].Code != 2 || repo.codes[len(repo.codes)-1] != "ABCDEFGH" ||
		len(repo.codes) != 2 {
		t.Fatalf("tester index %v (beta code %d), codes %v", ids, *index[1].Code, repo.codes)
	}
	signature, err := base64.StdEncoding.DecodeString(tester.Header().Get("X-Neo-Sig"))
	if err != nil || !ed25519.Verify(key.Public().(ed25519.PublicKey), tester.Body.Bytes(), signature) {
		t.Fatal("the tester index's X-Neo-Sig does not verify")
	}
	// The cached index is untouched.
	if again := request(t, handler, "/v1/index", nil, http.StatusOK); again.Body.String() != base.Body.String() {
		t.Fatal("the tester entries leaked into the cached index")
	}
	request(t, handler, "/v1/index", map[string]string{TestsHeader: strings.Repeat("ZZZZZZZZ,", 17)}, http.StatusBadRequest)
}
