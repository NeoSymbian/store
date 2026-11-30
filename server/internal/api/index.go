// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

func (s *server) index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Accept-Encoding")
	encoding := indexEncoding(strings.Join(r.Header.Values("Accept-Encoding"), ","))
	if encoding == "" {
		writeError(w, http.StatusNotAcceptable, "no supported content encoding")
		return
	}
	apps, err := s.repo.Index(r.Context())
	if err != nil {
		writeFailure(w, err)
		return
	}
	body, err := json.Marshal(array(apps))
	if err != nil {
		writeFailure(w, err)
		return
	}
	if len(s.signing) != ed25519.PrivateKeySize {
		writeFailure(w, errors.New("invalid index signing key"))
		return
	}

	signature := ed25519.Sign(s.signing, body)
	digest := sha256.Sum256(body)
	tag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("ETag", "W/"+tag)
	w.Header().Set("X-Neo-Sig", base64.StdEncoding.EncodeToString(signature))
	w.Header().Set("Cache-Control", "no-cache")
	if matchingETag(strings.Join(r.Header.Values("If-None-Match"), ","), tag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	if encoding == "gzip" {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		// Writes to the in-memory buffer cannot return an I/O error.
		_, _ = writer.Write(body)
		_ = writer.Close()
		body = compressed.Bytes()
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
