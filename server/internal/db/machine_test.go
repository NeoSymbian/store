// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// The header npk-pack sign-upload writes for seed 0x11 x 32, the body "npk", channel dev and time 1700000000
// (crates/npk upload_header_matches_the_server): Ed25519 is deterministic, so both sides must agree byte for byte.
func TestUploadMessageVector(t *testing.T) {
	const sig = "fe5070c576d0b06fe83a3d99d1eb76faa09db64aaaf9524df8fb708d648ecb54e21f682b7260c9ab9da97bea448fb77d42bdf8f8550e4b970e2db21c76cb6d04"
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, 32))
	msg := UploadMessage(sha256.Sum256([]byte("npk")), "dev", 1700000000)
	if got := hex.EncodeToString(ed25519.Sign(key, msg)); got != sig {
		t.Fatalf("signature %s, npk-pack signs %s", got, sig)
	}
	raw, _ := hex.DecodeString(sig)
	if !ed25519.Verify(key.Public().(ed25519.PublicKey), msg, raw) {
		t.Fatal("npk-pack's upload signature does not verify")
	}
}
