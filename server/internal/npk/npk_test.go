// SPDX-License-Identifier: Apache-2.0

package npk_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/NeoSymbian/store/server/internal/npk"
	"github.com/NeoSymbian/store/server/internal/npk/npktest"
)

var devKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))

const uid = 0xE1000014

func read(t *testing.T, data []byte) (npk.Package, error) {
	t.Helper()
	return npk.Read(bytes.NewReader(data), int64(len(data)))
}

func TestReadsAGoodPackage(t *testing.T) {
	pkg, err := read(t, npktest.Simple(devKey, uid, "tasks", "1.4.0", 14, "e32-aarch32"))
	if err != nil {
		t.Fatal(err)
	}
	if pkg.UID != uid || pkg.Key != "tasks" || pkg.Code != 14 || pkg.Version != [3]uint32{1, 4, 0} ||
		pkg.ABI != "e32-aarch32" || pkg.SignerKey != hex.EncodeToString(devKey.Public().(ed25519.PublicKey)) ||
		len(pkg.Capabilities) != 1 || pkg.Capabilities[0] != "NetworkServices" || pkg.Raw["format"] != int64(1) {
		t.Fatalf("unexpected package %+v", pkg)
	}
}

func TestRefuses(t *testing.T) {
	exe := npktest.E32(uid, uid, 0, npktest.NetworkServices, 512)
	good := npktest.Manifest(uid, "tasks", "1.0.0", 1, "e32-aarch32", exe, "")
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	entries := []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}}
	bomb := bytes.Repeat([]byte{0}, npk.MaxUnpacked+1)
	cases := map[string][]byte{
		"tampered file": npktest.Build(good, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: append(exe[:len(exe):len(exe)], 1)}}, devKey),
		"tampered manifest": npktest.BuildRaw(strings.Replace(good, "Test Vendor", "Evil Vendor", 1), entries,
			npktest.Signature(good, entries, devKey)),
		"no signature": npktest.Build(good, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}}, nil),
		"wrong key": npktest.BuildRaw(good, entries, append(append([]byte{}, other.Public().(ed25519.PublicKey)...),
			npktest.Signature(good, entries, devKey)[32:]...)),
		"path traversal": npktest.Build(good, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}, {Name: "../x", Data: []byte("x")}}, devKey),
		"unlisted entry": npktest.Build(good, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}, {Name: "extra.bin", Data: []byte("x")}}, devKey),
		"case duplicate": npktest.Build(good, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}, {Name: "sys/bin/test.exe", Data: exe}}, devKey),
		"zip bomb":       npktest.Build(good, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}, {Name: "big", Data: bomb}}, devKey),
		"caps mismatch": npktest.Build(strings.Replace(good, `["NetworkServices"]`, `["NetworkServices","Location"]`, 1),
			[]npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}}, devKey),
		"uid outside the blocks": npktest.Simple(devKey, 0xE2001234, "tasks", "1.0.0", 1, "e32-aarch32"),
		"bad protocol": npktest.Build(strings.Replace(good, "format = 1", "format = 1\n[requires]\nprotocol = \"1.x\"", 1),
			[]npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}}, devKey),
		"unknown abi": npktest.Simple(devKey, uid, "tasks", "1.0.0", 1, "arm64-linux"),
		"bad target": npktest.Build(good+"[[file]]\nsrc = \"x.txt\"\ntarget = \"c:\\\\sys\\\\bin\\\\EKERN.EXE\"\nsha256 = \""+
			hexSum("x")+"\"\n", []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}, {Name: "x.txt", Data: []byte("x")}}, devKey),
		"private of another sid": npktest.Build(good+"[[file]]\nsrc = \"x.txt\"\ntarget = \"!:\\\\private\\\\10003a3f\\\\x.txt\"\nsha256 = \""+
			hexSum("x")+"\"\n", []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}, {Name: "x.txt", Data: []byte("x")}}, devKey),
		"patch install": npktest.Build(strings.Replace(good, `install = "new"`, `install = "patch"`, 1),
			[]npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}}, devKey),
		"not a zip": []byte("PK\x03\x04 nope"),
	}
	for name, data := range cases {
		if _, err := read(t, data); testing.Verbose() && err != nil {
			t.Logf("%s: %v", name, err)
		} else if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestAcceptsPrivateAndResourceFiles(t *testing.T) {
	exe := npktest.E32(uid, uid, 0, npktest.NetworkServices, 512)
	m := npktest.Manifest(uid, "tasks", "1.0.0", 1, "e32-aarch32", exe,
		"[[file]]\nsrc = \"r.txt\"\ntarget = \"!:\\\\private\\\\e1000014\\\\readme.txt\"\nop = \"text\"\noptions = [\"continue\"]\nsha256 = \""+hexSum("r")+"\"\n"+
			"[[file]]\nsrc = \"i.png\"\ntarget = \"!:\\\\resource\\\\apps\\\\tasks\\\\i.png\"\nsha256 = \""+hexSum("i")+"\"\n"+
			"[[file]]\ntarget = \"!:\\\\private\\\\e1000014\\\\cache.db\"\nop = \"null\"\n[x-future]\nanything = 1\n")
	pkg, err := read(t, npktest.Build(m, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}, {Name: "r.txt", Data: []byte("r")}, {Name: "i.png", Data: []byte("i")}}, devKey))
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.Files) != 4 {
		t.Fatalf("files %+v", pkg.Files)
	}
}

// NeoSymbian's own apps keep their ROM UIDs (NS18); the store decides who may use the block.
func TestSystemBlockAndProtocol(t *testing.T) {
	const phone = 0xE0005001
	exe := npktest.E32(phone, phone, 0, npktest.NetworkServices, 512)
	m := npktest.Manifest(phone, "phone", "1.0.0", 2612161530, "e32-aarch32", exe, "")
	m = strings.Replace(m, "format = 1", "format = 1\n[requires]\nprotocol = \"1.19\"", 1)
	pkg, err := read(t, npktest.Build(m, []npktest.Entry{{Name: "sys/bin/TEST.EXE", Data: exe}}, devKey))
	if err != nil {
		t.Fatal(err)
	}
	if pkg.UID != phone || pkg.Protocol != "1.19" {
		t.Fatalf("uid %#x protocol %q", pkg.UID, pkg.Protocol)
	}
}

func FuzzRead(f *testing.F) {
	f.Add(npktest.Simple(devKey, uid, "tasks", "1.0.0", 1, "e32-aarch32"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = npk.Read(bytes.NewReader(data), int64(len(data)))
	})
}

func hexSum(s string) string {
	d := sha256.Sum256([]byte(s))
	return hex.EncodeToString(d[:])
}

// testdata/npk-pack.npk is crates/npk's npk-pack output (seed 0x11 × 32): the Rust packer and this reader agree.
func TestReadsNPKPackOutput(t *testing.T) {
	data, err := os.ReadFile("testdata/npk-pack.npk")
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := read(t, data)
	if err != nil {
		t.Fatal(err)
	}
	signer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, 32)).Public().(ed25519.PublicKey)
	if pkg.Key != "tasks" || pkg.UID != 0xE1000014 || pkg.Code != 2612161530 || pkg.Version != [3]uint32{1, 2, 3} ||
		pkg.SignerKey != hex.EncodeToString(signer) || strings.Join(pkg.Capabilities, ",") != "NetworkServices,ReadUserData" {
		t.Fatalf("npk-pack output read as %+v", pkg)
	}
}

// testdata/npk-pack-icon.npk: the same package packed with `npk-pack --icon` (ST16): [app] icon is a signed entry.
func TestReadsNPKPackIcon(t *testing.T) {
	data, err := os.ReadFile("testdata/npk-pack-icon.npk")
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := read(t, data)
	if err != nil {
		t.Fatal(err)
	}
	if pkg.Key != "tasks" || pkg.Icon != "icon.png" {
		t.Fatalf("npk-pack --icon output read as %+v", pkg)
	}
}
