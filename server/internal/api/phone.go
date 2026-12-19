// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/npk"
)

const (
	maxPostBody    = 8 << 10
	maxUpdatesBody = 64 << 10
	maxInstalled   = 500
	maxReviewText  = 2000
	maxTestCodes   = 16
	clockSkew      = 10 * time.Minute
)

var (
	devicePattern  = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	versionPattern = regexp.MustCompile(`^[0-9]{1,5}(\.[0-9]{1,5}){0,2}$`)
)

func (s *server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.repo.Ping(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeResult(w, map[string]string{"status": "ok"}, nil)
}

// target reads ?abi=, ?device=, ?channel= and ?protocol= (index) or the same fields of a body: abi defaults to
// today's ABI, device to any, channel to stable and protocol to no filter (NS18).
func target(abi, device, channel, protocol string) (catalog.Target, bool) {
	if abi == "" {
		abi = catalog.DefaultABI
	}
	if channel == "" {
		channel = catalog.ChannelStable
	}
	p, err := catalog.ParseProtocol(protocol)
	return catalog.Target{ABI: abi, Device: device, Channel: channel, Protocol: p},
		err == nil && slices.Contains(npk.ABIs, abi) && (device == "" || devicePattern.MatchString(device)) &&
			(channel == catalog.ChannelStable || channel == catalog.ChannelDev)
}

func (s *server) reviews(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	q := r.URL.Query()
	if len(q.Get("cursor")) > 256 {
		writeError(w, http.StatusBadRequest, catalog.ErrBadCursor.Error())
		return
	}
	page, err := s.repo.Reviews(r.Context(), r.PathValue("id"), q.Get("sort"), q.Get("cursor"))
	writeResult(w, page, err)
}

type ratingBody struct {
	Stars   int    `json:"stars"`
	Text    string `json:"text"`
	Version string `json:"version"`
	TS      int64  `json:"ts"`
	PubKey  string `json:"pubkey"`
	Sig     string `json:"sig"`
}

func (s *server) rate(w http.ResponseWriter, r *http.Request) {
	var body ratingBody
	if !s.decode(w, r, maxPostBody, &body) {
		return
	}
	pub, sig, ok := keyAndSig(body.PubKey, body.Sig)
	text := body.Text
	switch {
	case !ok:
		writeError(w, http.StatusBadRequest, "pubkey and sig must be base64 Ed25519 values")
		return
	case body.Stars < 1 || body.Stars > 5:
		writeError(w, http.StatusBadRequest, "stars must be 1 to 5")
		return
	case !versionPattern.MatchString(body.Version):
		writeError(w, http.StatusBadRequest, "version must be the installed major.minor.build")
		return
	case len(text) > maxReviewText || !utf8.ValidString(text) || strings.ContainsRune(text, 0):
		writeError(w, http.StatusBadRequest, "text must be UTF-8 without NUL, at most 2000 bytes")
		return
	case !s.fresh(body.TS):
		writeError(w, http.StatusBadRequest, "ts must be the device's Unix time in seconds, within 10 minutes")
		return
	}
	rating := catalog.Rating{AppID: r.PathValue("id"), Stars: body.Stars, Text: body.Text, Version: body.Version,
		TS: body.TS, PubKey: pub, Sig: sig}
	// The text is stored exactly as signed, so the stored signature still verifies.
	if !ed25519.Verify(pub, catalog.RatingMessage(rating), sig) {
		writeError(w, http.StatusBadRequest, "signature does not verify")
		return
	}
	if !s.limits.allow("rate-key:"+hex.EncodeToString(pub), keyBurst, keyRefill) {
		tooMany(w)
		return
	}
	err := s.repo.Rate(r.Context(), rating)
	if err == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeFailure(w, err)
}

type reportBody struct {
	Reason string `json:"reason"`
	TS     int64  `json:"ts"`
	PubKey string `json:"pubkey"`
	Sig    string `json:"sig"`
}

func (s *server) report(w http.ResponseWriter, r *http.Request) {
	var body reportBody
	if !s.decode(w, r, maxPostBody, &body) {
		return
	}
	reviewedHex := strings.ToLower(r.PathValue("key"))
	reviewed, err := hex.DecodeString(reviewedHex)
	pub, sig, ok := keyAndSig(body.PubKey, body.Sig)
	switch {
	case err != nil || len(reviewed) != ed25519.PublicKeySize:
		writeError(w, http.StatusNotFound, "not found")
		return
	case !ok:
		writeError(w, http.StatusBadRequest, "pubkey and sig must be base64 Ed25519 values")
		return
	case len(body.Reason) > 500 || !utf8.ValidString(body.Reason) || strings.ContainsRune(body.Reason, 0):
		writeError(w, http.StatusBadRequest, "reason must be UTF-8 without NUL, at most 500 bytes")
		return
	case !s.fresh(body.TS):
		writeError(w, http.StatusBadRequest, "ts must be the device's Unix time in seconds, within 10 minutes")
		return
	case !ed25519.Verify(pub, catalog.ReportMessage(r.PathValue("id"), reviewedHex, body.TS, body.Reason), sig):
		writeError(w, http.StatusBadRequest, "signature does not verify")
		return
	}
	if !s.limits.allow("report-key:"+hex.EncodeToString(pub), keyBurst, keyRefill) {
		tooMany(w)
		return
	}
	if err := s.repo.Report(r.Context(), r.PathValue("id"), reviewed, pub, strings.TrimSpace(body.Reason)); err != nil {
		writeFailure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type updatesBody struct {
	ABI       string              `json:"abi"`
	Device    string              `json:"device"`
	Channel   string              `json:"channel"`
	Protocol  string              `json:"protocol"`
	Installed []catalog.Installed `json:"installed"`
}

func (s *server) updates(w http.ResponseWriter, r *http.Request) {
	var body updatesBody
	if !s.decode(w, r, maxUpdatesBody, &body) {
		return
	}
	t, ok := target(body.ABI, body.Device, body.Channel, body.Protocol)
	if !ok || len(body.Installed) > maxInstalled {
		writeError(w, http.StatusBadRequest, "abi must be a known ABI, device a code name, channel stable or dev, protocol MAJOR.MINOR, and installed at most 500 pairs")
		return
	}
	if t.Tests, ok = s.tests(w, r); !ok {
		return
	}
	updates, err := s.repo.Updates(r.Context(), t, body.Installed)
	for i := range updates {
		updates[i].Capabilities = array(updates[i].Capabilities)
		updates[i].SystemCaps = array(updates[i].SystemCaps)
		updates[i].Devices = array(updates[i].Devices)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeResult(w, array(updates), err)
}

// TestsHeader carries the phone's invite codes, comma-separated (ST19): their apps' Dev releases show on any channel.
const TestsHeader = "X-Neo-Tests"

var testCode = regexp.MustCompile(`^[ABCDEFGHJKMNPQRSTUVWXYZ2-9]{8}$`)

// tests resolves X-Neo-Tests to the apps of its valid codes. Malformed, unknown, expired and revoked codes are
// ignored alike; more than 16 codes are refused (400).
func (s *server) tests(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	var codes []string
	sent := 0
	for _, value := range r.Header.Values(TestsHeader) {
		for code := range strings.SplitSeq(value, ",") {
			if code = strings.ToUpper(strings.TrimSpace(code)); code == "" {
				continue
			}
			if sent++; sent > maxTestCodes {
				writeError(w, http.StatusBadRequest, TestsHeader+" carries at most 16 codes")
				return nil, false
			}
			if testCode.MatchString(code) && !slices.Contains(codes, code) {
				codes = append(codes, code)
			}
		}
	}
	if len(codes) == 0 {
		return nil, true
	}
	apps, err := s.repo.TestApps(r.Context(), codes)
	if err != nil {
		writeFailure(w, err)
		return nil, false
	}
	return apps, true
}

// decode applies the per-address rate limit and reads one bounded JSON object with no unknown fields.
func (s *server) decode(w http.ResponseWriter, r *http.Request, limit int64, into any) bool {
	if !s.limits.allow("ip:"+s.clientIP(r), ipBurst, ipRefill) {
		tooMany(w)
		return false
	}
	if mediaType := r.Header.Get("Content-Type"); mediaType != "" && !strings.HasPrefix(mediaType, "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, "send application/json")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(into); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
		}
		return false
	}
	if decoder.More() {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

func (s *server) fresh(ts int64) bool {
	now := s.now()
	t := time.Unix(ts, 0)
	return t.After(now.Add(-clockSkew)) && t.Before(now.Add(clockSkew))
}

func keyAndSig(pubText, sigText string) (ed25519.PublicKey, []byte, bool) {
	pub, err1 := base64.StdEncoding.DecodeString(pubText)
	sig, err2 := base64.StdEncoding.DecodeString(sigText)
	return pub, sig, err1 == nil && err2 == nil && len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize
}

func tooMany(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "60")
	writeError(w, http.StatusTooManyRequests, "too many requests")
}
