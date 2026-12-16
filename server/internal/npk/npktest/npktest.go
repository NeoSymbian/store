// SPDX-License-Identifier: Apache-2.0

// Package npktest builds signed .npk packages for tests. It is not a packer: crates/npk's npk-pack is (ST3).
package npktest

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/NeoSymbian/store/server/internal/npk"
)

// E32 returns a minimal V-format E32 EXE header with these values, padded to size bytes.
func E32(uid3, sid, vid uint32, caps uint64, size int) []byte {
	h := make([]byte, max(size, 156))
	for off, v := range map[int]uint32{0: 0x1000007A, 8: uid3, 16: 0x434F5045, 44: 0x02000028,
		128: sid, 132: vid, 136: uint32(caps), 140: uint32(caps >> 32)} {
		binary.LittleEndian.PutUint32(h[off:], v)
	}
	return h
}

// Entry is one zip entry; the manifest goes first, META/SIGNATURE is added by Build.
type Entry struct {
	Name string
	Data []byte
}

// Manifest returns a valid manifest for one EXE (TEST.EXE, uid3 = sid = uid) with NetworkServices, plus extra TOML.
func Manifest(uid uint32, key, version string, code uint64, abi string, exe []byte, extra string) string {
	d := sha256.Sum256(exe)
	return fmt.Sprintf(`format = 1
[package]
key = %q
uid = 0x%08X
vendor = "Test Vendor"
version = %q
code = %d
abi = %q
install = "new"
[text.en]
name = "Test app"
caption = "Test"
group = "Apps"
[[exe]]
file = "sys/bin/TEST.EXE"
uid3 = 0x%08X
caps = ["NetworkServices"]
[[file]]
src = "sys/bin/TEST.EXE"
target = "!:\\sys\\bin\\TEST.EXE"
sha256 = "%s"
%s`, key, uid, version, code, abi, uid, hex.EncodeToString(d[:]), extra)
}

// NetworkServices is the capability bit the default manifest asks for.
const NetworkServices = 1 << 13

// Signature returns META/SIGNATURE's 96 bytes for this manifest and entries.
func Signature(manifest string, entries []Entry, key ed25519.PrivateKey) []byte {
	digests := map[string][32]byte{}
	for _, e := range entries {
		digests[e.Name] = sha256.Sum256(e.Data)
	}
	msg := npk.SignedMessage(sha256.Sum256([]byte(manifest)), digests)
	return append(append([]byte{}, key.Public().(ed25519.PublicKey)...), ed25519.Sign(key, msg)...)
}

// Build zips the manifest and the entries and signs them with key (nil: no signature).
func Build(manifest string, entries []Entry, key ed25519.PrivateKey) []byte {
	var sig []byte
	if key != nil {
		sig = Signature(manifest, entries, key)
	}
	return BuildRaw(manifest, entries, sig)
}

// BuildRaw zips the manifest and the entries with sig as META/SIGNATURE (nil: none), for forged packages.
func BuildRaw(manifest string, entries []Entry, sig []byte) []byte {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, _ := z.CreateHeader(&zip.FileHeader{Name: npk.ManifestPath, Method: zip.Store})
	_, _ = w.Write([]byte(manifest))
	for _, e := range entries {
		w, _ := z.CreateHeader(&zip.FileHeader{Name: e.Name, Method: zip.Deflate})
		_, _ = w.Write(e.Data)
	}
	if sig != nil {
		w, _ := z.CreateHeader(&zip.FileHeader{Name: npk.SignaturePath, Method: zip.Store})
		_, _ = w.Write(sig)
	}
	_ = z.Close()
	return buf.Bytes()
}

// Simple builds a valid signed one-EXE package.
func Simple(key ed25519.PrivateKey, uid uint32, appKey, version string, code uint64, abi string) []byte {
	exe := E32(uid, uid, 0, NetworkServices, 512)
	return Build(Manifest(uid, appKey, version, code, abi, exe, ""), []Entry{{"sys/bin/TEST.EXE", exe}}, key)
}
