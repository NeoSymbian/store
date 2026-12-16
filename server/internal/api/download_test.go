// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/NeoSymbian/store/server/internal/catalog"
)

type packageStore struct {
	testImages
	body  []byte
	size  int64
	opens int
	err   error
}

type packageReader struct {
	*bytes.Reader
}

func (packageReader) Close() error {
	return nil
}

func (s *packageStore) OpenPackage(context.Context, string) (io.ReadSeekCloser, int64, error) {
	s.opens++
	if s.err != nil {
		return nil, 0, s.err
	}
	return packageReader{bytes.NewReader(s.body)}, s.size, nil
}

func packageFixture() (*testRepo, *packageStore) {
	body := []byte("0123456789")
	hash := sha256.Sum256(body)
	metadata := catalog.PackageDownload{
		AppID:   "example",
		Version: "1.2.3",
		Format:  "sisx",
		SHA256:  hex.EncodeToString(hash[:]),
		Size:    int64(len(body)),
	}
	return &testRepo{pkg: metadata}, &packageStore{body: body, size: metadata.Size}
}

func TestClassicDownloadRanges(t *testing.T) {
	repo, objects := packageFixture()
	handler := New(repo, objects, nil, Options{})
	path := "/dl/" + repo.pkg.SHA256
	etag := `"` + repo.pkg.SHA256 + `"`

	cases := []struct {
		name         string
		method       string
		rangeHeader  string
		ifRange      string
		status       int
		body         string
		contentRange string
		contentSize  string
		counted      bool
	}{
		{"original", "GET", "", "", 200, "0123456789", "", "10", true},
		{"HEAD", "HEAD", "bytes=0-2", "", 200, "", "", "10", false},
		{"from start", "GET", "bytes=0-4", "", 206, "01234", "bytes 0-4/10", "5", true},
		{"closed", "GET", "bytes=1-3", "", 206, "123", "bytes 1-3/10", "3", false},
		{"open", "GET", "bytes=7-", etag, 206, "789", "bytes 7-9/10", "3", false},
		{"suffix", "GET", "ByTes=-2", "", 206, "89", "bytes 8-9/10", "2", false},
		{"oversized suffix", "GET", "bytes=-50", "", 206, "0123456789", "bytes 0-9/10", "10", false},
		{"clamped end", "GET", "bytes=6-99", "", 206, "6789", "bytes 6-9/10", "4", false},
		{"no overlap", "GET", "bytes=10-", "", 416, "", "bytes */10", "", false},
		{"zero suffix", "GET", "bytes=-0", "", 416, "", "bytes */10", "", false},
		{"range mismatch", "GET", "bytes=7-", `"stale"`, 200, "0123456789", "", "10", true},
		{"weak validator", "GET", "bytes=7-", "W/" + etag, 200, "0123456789", "", "10", true},
		{"multipart", "GET", "bytes=1-3,7-9", "", 200, "0123456789", "", "10", true},
		{"unknown unit", "GET", "items=1-3", "", 200, "0123456789", "", "10", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, path, nil)
			req.Header.Set("Range", tc.rangeHeader)
			req.Header.Set("If-Range", tc.ifRange)
			recorder := httptest.NewRecorder()
			before := len(repo.counted)
			handler.ServeHTTP(recorder, req)
			response := recorder.Result()
			defer response.Body.Close()
			if counted := len(repo.counted) > before; counted != tc.counted {
				t.Errorf("counted a download = %v, want %v", counted, tc.counted)
			}

			if response.StatusCode != tc.status || response.Header.Get("Content-Range") != tc.contentRange {
				t.Fatalf("status = %d, Content-Range = %q", response.StatusCode, response.Header.Get("Content-Range"))
			}
			if tc.status >= 400 {
				return
			}
			if recorder.Body.String() != tc.body || response.Header.Get("Content-Length") != tc.contentSize {
				t.Fatalf("body = %q, Content-Length = %q", recorder.Body, response.Header.Get("Content-Length"))
			}
			for name, want := range map[string]string{
				"Accept-Ranges":       "bytes",
				"Content-Type":        "application/vnd.symbian.install",
				"Content-Disposition": "attachment; filename=example-1.2.3.sisx",
				"Cache-Control":       "no-store, no-transform",
				"ETag":                etag,
			} {
				if got := response.Header.Get(name); got != want {
					t.Errorf("%s = %q, want %q", name, got, want)
				}
			}
		})
	}
}

func TestClassicDownloadChecksVisibilityAndObjectSize(t *testing.T) {
	repo, objects := packageFixture()
	handler := New(repo, objects, nil, Options{})
	request(t, handler, "/dl/malformed", nil, http.StatusNotFound)
	if repo.lookups != 0 {
		t.Fatal("malformed digest reached the catalogue")
	}
	request(t, handler, "/dl/"+strings.Repeat("0", 64), nil, http.StatusNotFound)
	if repo.lookups != 1 || objects.opens != 0 {
		t.Fatal("unknown or unpublished digest reached object storage")
	}
	path := "/dl/" + repo.pkg.SHA256
	objects.err = errors.New("object stat failed")
	request(t, handler, path, nil, http.StatusInternalServerError)
	objects.err = nil
	objects.size++
	request(t, handler, path, nil, http.StatusInternalServerError)
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (r *deadlineRecorder) SetWriteDeadline(deadline time.Time) error {
	r.deadlines = append(r.deadlines, deadline)
	return nil
}

func TestClassicDownloadRefreshesWriteDeadline(t *testing.T) {
	repo, objects := packageFixture()
	handler := New(repo, objects, nil, Options{})
	req := httptest.NewRequest(http.MethodGet, "/dl/"+repo.pkg.SHA256, nil)
	recorder := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	before := time.Now()
	handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK || len(recorder.deadlines) < 2 {
		t.Fatalf("status = %d, deadlines = %v", recorder.Code, recorder.deadlines)
	}
	for _, deadline := range recorder.deadlines {
		if deadline.Before(before.Add(downloadIdleTimeout)) || deadline.After(time.Now().Add(downloadIdleTimeout)) {
			t.Fatalf("unexpected idle deadline %v", deadline)
		}
	}
}
