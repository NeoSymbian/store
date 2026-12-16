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
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/NeoSymbian/store/server/internal/catalog"
)

// signedIndex is one rendered index: the exact body, its signature, its ETag and the gzip encoding.
type signedIndex struct {
	generation int64
	body, gzip []byte
	signature  string
	tag        string
}

// indexCache keeps the signed index per (abi, device) until the catalogue generation changes, so a request (or the
// readiness probe) no longer queries, marshals, compresses and signs the whole catalogue each time.
type indexCache struct {
	mu      sync.Mutex
	entries map[string]*signedIndex
}

const maxIndexVariants = 64

func (s *server) signedIndex(ctx context.Context, t catalog.Target) (*signedIndex, error) {
	// Read the generation first: the body read after it is at least that new.
	generation, err := s.repo.Generation(ctx)
	if err != nil {
		return nil, err
	}
	key := fmt.Sprint(t.ABI, "\x00", t.Device, "\x00", t.Channel, "\x00", t.Protocol)
	s.indexes.mu.Lock()
	cached := s.indexes.entries[key]
	s.indexes.mu.Unlock()
	if cached != nil && cached.generation == generation {
		return cached, nil
	}
	apps, err := s.repo.Index(ctx, t)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(array(apps))
	if err != nil {
		return nil, err
	}
	if len(s.signing) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid index signing key")
	}
	digest := sha256.Sum256(body)
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	// Writes to the in-memory buffer cannot return an I/O error.
	_, _ = writer.Write(body)
	_ = writer.Close()
	entry := &signedIndex{
		generation: generation, body: body, gzip: compressed.Bytes(),
		signature: base64.StdEncoding.EncodeToString(ed25519.Sign(s.signing, body)),
		tag:       `"` + hex.EncodeToString(digest[:]) + `"`,
	}
	s.indexes.mu.Lock()
	if s.indexes.entries == nil || len(s.indexes.entries) >= maxIndexVariants {
		s.indexes.entries = map[string]*signedIndex{}
	}
	s.indexes.entries[key] = entry
	s.indexes.mu.Unlock()
	return entry, nil
}

func (s *server) index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Accept-Encoding")
	encoding := indexEncoding(strings.Join(r.Header.Values("Accept-Encoding"), ","))
	if encoding == "" {
		writeError(w, http.StatusNotAcceptable, "no supported content encoding")
		return
	}
	query := r.URL.Query()
	t, ok := target(query.Get("abi"), query.Get("device"), query.Get("channel"), query.Get("protocol"))
	if !ok {
		writeError(w, http.StatusBadRequest, "abi must be a known ABI, device a code name, channel stable or dev and protocol MAJOR.MINOR")
		return
	}
	index, err := s.signedIndex(r.Context(), t)
	if err != nil {
		writeFailure(w, err)
		return
	}

	w.Header().Set("ETag", "W/"+index.tag)
	w.Header().Set("X-Neo-Sig", index.signature)
	w.Header().Set("Cache-Control", "no-cache")
	if matchingETag(strings.Join(r.Header.Values("If-None-Match"), ","), index.tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	body := index.body
	if encoding == "gzip" {
		body = index.gzip
		w.Header().Set("Content-Encoding", "gzip")
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

func indexEncoding(header string) string {
	gzipWeight, identityWeight, anyWeight := -1.0, -1.0, -1.0
	for item := range strings.SplitSeq(header, ",") {
		coding, params, _ := strings.Cut(item, ";")
		weight := encodingWeight(params)
		switch strings.ToLower(strings.TrimSpace(coding)) {
		case "gzip":
			gzipWeight = weight
		case "identity":
			identityWeight = weight
		case "*":
			anyWeight = weight
		}
	}
	if gzipWeight < 0 {
		gzipWeight = anyWeight
	}
	if gzipWeight > 0 && gzipWeight >= identityWeight {
		return "gzip"
	}
	if identityWeight == 0 || identityWeight < 0 && anyWeight == 0 {
		return ""
	}
	return "identity"
}

func encodingWeight(params string) float64 {
	for param := range strings.SplitSeq(params, ";") {
		key, value, found := strings.Cut(param, "=")
		if !found || !strings.EqualFold(strings.TrimSpace(key), "q") {
			continue
		}
		weight, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil || !(weight >= 0 && weight <= 1) {
			return 0
		}
		return weight
	}
	return 1
}

func matchingETag(header, target string) bool {
	header = strings.TrimSpace(header)
	if header == "*" {
		return true
	}
	for header != "" {
		header = strings.TrimLeft(header, " \t,")
		header = strings.TrimPrefix(header, "W/")
		if !strings.HasPrefix(header, `"`) {
			break
		}
		end := strings.IndexByte(header[1:], '"')
		if end < 0 {
			break
		}
		tag, rest := header[:end+2], strings.TrimSpace(header[end+2:])
		if rest != "" && rest[0] != ',' {
			break
		}
		if tag == target {
			return true
		}
		header = rest
	}
	return false
}
