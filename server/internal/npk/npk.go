// SPDX-License-Identifier: Apache-2.0

// Package npk reads and checks a NeoSymbian `.npk` package (docs apps/store.md, "The package format"): a zip whose
// first entry is a stored manifest.toml, the files it lists, and META/SIGNATURE, the developer's Ed25519 signature.
package npk

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/NeoSymbian/store/server/internal/sis"
)

const (
	MaxPackage  = 64 << 20
	MaxUnpacked = 256 << 20
	maxEntries  = 4096
	// Domain prefixes the signed digest message (META/SIGNATURE).
	Domain        = "neostore-npk-v1\x00"
	SignaturePath = "META/SIGNATURE"
	ManifestPath  = "manifest.toml"
	// The store assigns third-party UIDs from this block (store.md, "Third-party UIDs").
	FirstUID uint32 = 0xE1000000
	LastUID  uint32 = 0xE1FFFFFF
	// NeoSymbian's own apps keep their ROM UIDs (NS18); only the developer holding this block may use them.
	SystemFirstUID uint32 = 0xE0000000
	SystemLastUID  uint32 = 0xE0FFFFFF
	uid1EXE        uint32 = 0x1000007A
)

// ABIs a release may name (NS15).
var ABIs = []string{"e32-aarch32", "elf64"}

var (
	keyPattern     = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,15}$`)
	langPattern    = regexp.MustCompile(`^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$`)
	installTypes   = []string{"new", "upgrade", "patch", "partial"}
	fileOps        = []string{"install", "run", "text", "null"}
	runOptions     = []string{"install", "remove", "wait"}
	textOptions    = []string{"continue", "skip", "abort", "exit"}
	devicePattern  = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	protocolText   = regexp.MustCompile(`^[0-9]{1,4}\.[0-9]{1,4}$`)
	targetDrive    = regexp.MustCompile(`^(!|[A-Za-z]):\\`)
	errNoSignature = errors.New("META/SIGNATURE is missing")
)

// Manifest is the part of manifest.toml the store checks. Unknown keys are kept in Package.Raw.
type Manifest struct {
	Format  int `toml:"format"`
	Package struct {
		Key          string `toml:"key"`
		UID          uint32 `toml:"uid"`
		Vendor       string `toml:"vendor"`
		Version      string `toml:"version"`
		Code         uint64 `toml:"code"`
		ABI          string `toml:"abi"`
		Install      string `toml:"install"`
		ShutdownApps bool   `toml:"shutdown_apps"`
	} `toml:"package"`
	Text     map[string]Text `toml:"text"`
	Requires struct {
		Protocol string   `toml:"protocol"`
		Platform string   `toml:"platform"`
		Devices  []string `toml:"devices"`
	} `toml:"requires"`
	Exe []struct {
		File string   `toml:"file"`
		UID3 uint32   `toml:"uid3"`
		SID  *uint32  `toml:"sid"`
		VID  uint32   `toml:"vid"`
		Caps []string `toml:"caps"`
	} `toml:"exe"`
	App struct {
		Exe       string `toml:"exe"`
		Icon      string `toml:"icon"`
		EntryIcon string `toml:"entry_icon"`
		Resident  bool   `toml:"resident"`
	} `toml:"app"`
	File []struct {
		Src     string   `toml:"src"`
		Target  string   `toml:"target"`
		Op      string   `toml:"op"`
		Options []string `toml:"options"`
		SHA256  string   `toml:"sha256"`
	} `toml:"file"`
}

type Text struct {
	Name    string `toml:"name" json:"name"`
	Caption string `toml:"caption" json:"caption,omitempty"`
	Group   string `toml:"group" json:"group,omitempty"`
	Summary string `toml:"summary" json:"summary,omitempty"`
}

// Exe is one checked [[exe]], with the values read from its E32 header.
type Exe struct {
	File string   `json:"file"`
	UID3 uint32   `json:"uid3"`
	SID  uint32   `json:"sid"`
	VID  uint32   `json:"vid"`
	Caps []string `json:"caps"`
}

type File struct {
	Src    string `json:"src,omitempty"`
	Target string `json:"target"`
	Op     string `json:"op"`
	SHA256 string `json:"sha256,omitempty"`
	Size   int64  `json:"size"`
}

// Package is what the store keeps of a checked package (releases.controller, the review page).
type Package struct {
	Key          string          `json:"key"`
	UID          uint32          `json:"uid"`
	Vendor       string          `json:"vendor"`
	Version      [3]uint32       `json:"version"`
	Code         uint64          `json:"code"`
	ABI          string          `json:"abi"`
	Install      string          `json:"install"`
	Resident     bool            `json:"resident"`
	Devices      []string        `json:"devices"`
	Protocol     string          `json:"protocol,omitempty"`
	Texts        map[string]Text `json:"texts"`
	Exes         []Exe           `json:"exes"`
	Files        []File          `json:"files"`
	Capabilities []string        `json:"requested_caps"`
	SignerKey    string          `json:"signer_key"`
	Raw          map[string]any  `json:"manifest"`
	// Icon is the zip entry [app] icon names ("" = none): the store listing's icon (ST16).
	Icon string `json:"icon,omitempty"`
}

// Read checks a whole package: layout, manifest, file digests, E32 headers and the developer signature. It does not
// decide whether the signer may publish this UID; the caller checks SignerKey and the UIDs against its records.
func Read(r io.ReaderAt, size int64) (Package, error) {
	if size <= 0 || size > MaxPackage {
		return Package{}, fmt.Errorf("package must be 1 to %d bytes", MaxPackage)
	}
	z, err := zip.NewReader(r, size)
	if err != nil {
		return Package{}, fmt.Errorf("not a zip archive: %w", err)
	}
	if len(z.File) == 0 || len(z.File) > maxEntries {
		return Package{}, fmt.Errorf("package must hold 1 to %d entries", maxEntries)
	}
	first := z.File[0]
	if first.Name != ManifestPath || first.Method != zip.Store {
		return Package{}, errors.New("manifest.toml must be the first entry and stored uncompressed")
	}

	entries := map[string]*zip.File{}
	folded := map[string]bool{}
	var unpacked uint64
	for _, f := range z.File {
		if err := checkPath(f.Name); err != nil {
			return Package{}, err
		}
		if f.FileInfo().IsDir() {
			continue
		}
		// Symbian file systems ignore case, so two names that differ only in case would collide on the phone.
		if folded[strings.ToLower(f.Name)] {
			return Package{}, fmt.Errorf("duplicate entry %q", f.Name)
		}
		folded[strings.ToLower(f.Name)] = true
		unpacked += f.UncompressedSize64
		if unpacked > MaxUnpacked {
			return Package{}, fmt.Errorf("package unpacks to more than %d bytes", MaxUnpacked)
		}
		if strings.HasPrefix(f.Name, "META/") && f.Name != SignaturePath {
			return Package{}, fmt.Errorf("unknown META entry %q", f.Name)
		}
		entries[f.Name] = f
	}

	manifestBytes, err := readAll(first, 1<<20)
	if err != nil {
		return Package{}, fmt.Errorf("manifest.toml: %w", err)
	}
	var m Manifest
	if _, err := toml.Decode(string(manifestBytes), &m); err != nil {
		return Package{}, fmt.Errorf("manifest.toml: %w", err)
	}
	var raw map[string]any
	if _, err := toml.Decode(string(manifestBytes), &raw); err != nil {
		return Package{}, fmt.Errorf("manifest.toml: %w", err)
	}
	pkg, err := checkManifest(&m)
	if err != nil {
		return Package{}, err
	}
	pkg.Raw = raw

	// Hash every entry once; the signature, [[file]] and the E32 headers use the results.
	digests := map[string][32]byte{}
	heads := map[string][]byte{}
	for name, f := range entries {
		if name == SignaturePath {
			continue
		}
		h := sha256.New()
		rc, err := f.Open()
		if err != nil {
			return Package{}, fmt.Errorf("%s: %w", name, err)
		}
		var head bytes.Buffer
		_, err = io.Copy(h, io.TeeReader(rc, &limitedBuffer{&head, 256}))
		rc.Close()
		if err != nil {
			return Package{}, fmt.Errorf("%s: %w", name, err)
		}
		digests[name] = [32]byte(h.Sum(nil))
		heads[name] = head.Bytes()
	}

	listed := map[string]bool{ManifestPath: true, SignaturePath: true}
	for _, icon := range []string{m.App.Icon, m.App.EntryIcon} {
		if icon == "" {
			continue
		}
		if _, ok := digests[icon]; !ok {
			return Package{}, fmt.Errorf("[app] icon %q is not in the package", icon)
		}
		listed[icon] = true
	}
	pkg.Icon = m.App.Icon
	bySrc := map[string]int{}
	for i, f := range m.File {
		out := File{Target: f.Target, Op: f.Op}
		if out.Op == "" {
			out.Op = "install"
		}
		if out.Op == "null" {
			if f.Src != "" {
				return Package{}, fmt.Errorf("[[file]] %d: a null file has no src", i)
			}
			pkg.Files = append(pkg.Files, out)
			continue
		}
		d, ok := digests[f.Src]
		if !ok {
			return Package{}, fmt.Errorf("[[file]] src %q is not in the package", f.Src)
		}
		if _, dup := bySrc[f.Src]; dup {
			return Package{}, fmt.Errorf("[[file]] src %q is listed twice", f.Src)
		}
		bySrc[f.Src] = i
		if !strings.EqualFold(f.SHA256, hex.EncodeToString(d[:])) {
			return Package{}, fmt.Errorf("[[file]] %q: sha256 does not match the file", f.Src)
		}
		listed[f.Src] = true
		out.Src, out.SHA256, out.Size = f.Src, hex.EncodeToString(d[:]), int64(entries[f.Src].UncompressedSize64)
		pkg.Files = append(pkg.Files, out)
	}
	for name := range entries {
		if !listed[name] {
			return Package{}, fmt.Errorf("entry %q is not listed in [[file]]", name)
		}
	}

	if err := checkExes(&m, &pkg, bySrc, heads); err != nil {
		return Package{}, err
	}
	if err := checkTargets(&m, &pkg); err != nil {
		return Package{}, err
	}

	sigEntry, ok := entries[SignaturePath]
	if !ok {
		return Package{}, errNoSignature
	}
	sig, err := readAll(sigEntry, 96)
	if err != nil || len(sig) != ed25519.PublicKeySize+ed25519.SignatureSize {
		return Package{}, errors.New("META/SIGNATURE must be a 32-byte public key followed by a 64-byte signature")
	}
	pub := ed25519.PublicKey(sig[:ed25519.PublicKeySize])
	if !ed25519.Verify(pub, SignedMessage(sha256.Sum256(manifestBytes), digests), sig[ed25519.PublicKeySize:]) {
		return Package{}, errors.New("META/SIGNATURE does not verify")
	}
	pkg.SignerKey = hex.EncodeToString(pub)
	return pkg, nil
}

// SignedMessage is what META/SIGNATURE signs: Domain, sha256(manifest.toml), then for every other entry except
// META/*, sorted by name bytes: name, 0x00, sha256. crates/npk builds the same bytes.
func SignedMessage(manifest [32]byte, digests map[string][32]byte) []byte {
	names := make([]string, 0, len(digests))
	for name := range digests {
		if name != ManifestPath && !strings.HasPrefix(name, "META/") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	msg := append([]byte(Domain), manifest[:]...)
	for _, name := range names {
		d := digests[name]
		msg = append(append(append(msg, name...), 0), d[:]...)
	}
	return msg
}

func checkManifest(m *Manifest) (Package, error) {
	p := m.Package
	switch {
	case m.Format != 1:
		return Package{}, fmt.Errorf("unknown manifest format %d", m.Format)
	case !keyPattern.MatchString(p.Key):
		return Package{}, errors.New("[package] key must be 1-16 bytes of a-z, 0-9, '.', '_' or '-', starting with a letter")
	case !StoreUID(p.UID):
		return Package{}, fmt.Errorf("[package] uid %#08x is outside the store's blocks %#08x-%#08x", p.UID, SystemFirstUID, LastUID)
	case m.Requires.Protocol != "" && !protocolText.MatchString(m.Requires.Protocol):
		return Package{}, errors.New("[requires] protocol must be MAJOR.MINOR")
	case strings.TrimSpace(p.Vendor) == "" || len(p.Vendor) > 128:
		return Package{}, errors.New("[package] vendor is required (at most 128 bytes)")
	case p.Code == 0 || p.Code > 1<<53:
		return Package{}, errors.New("[package] code must be a positive integer")
	case !slices.Contains(ABIs, p.ABI):
		return Package{}, fmt.Errorf("[package] abi must be one of %s", strings.Join(ABIs, ", "))
	case p.Install != "" && !slices.Contains(installTypes, p.Install):
		return Package{}, fmt.Errorf("[package] install must be one of %s", strings.Join(installTypes, ", "))
	case p.Install == "patch" || p.Install == "partial":
		return Package{}, errors.New("the store publishes full packages only (install = new or upgrade)")
	}
	version, err := parseVersion(p.Version)
	if err != nil {
		return Package{}, err
	}
	if len(m.Text) == 0 {
		return Package{}, errors.New("at least one [text.<lang>] with a name is required")
	}
	for lang, t := range m.Text {
		if !langPattern.MatchString(lang) || strings.TrimSpace(t.Name) == "" || len(t.Name) > 128 || len(t.Caption) > 48 {
			return Package{}, fmt.Errorf("[text.%s] needs a name (≤128 bytes) and a caption of at most 48 bytes", lang)
		}
		if t.Group != "" && t.Group != "Apps" && t.Group != "Games" {
			return Package{}, fmt.Errorf("[text.%s] group must be Apps or Games", lang)
		}
	}
	for _, d := range m.Requires.Devices {
		if !devicePattern.MatchString(d) {
			return Package{}, fmt.Errorf("[requires] device %q is not a device code name", d)
		}
	}
	if len(m.Exe) == 0 {
		return Package{}, errors.New("at least one [[exe]] is required")
	}
	install := p.Install
	if install == "" {
		install = "new"
	}
	return Package{
		Key: p.Key, UID: p.UID, Vendor: p.Vendor, Version: version, Code: p.Code, ABI: p.ABI, Install: install,
		Resident: m.App.Resident, Devices: nonNil(m.Requires.Devices), Protocol: m.Requires.Protocol, Texts: m.Text,
	}, nil
}

// StoreUID reports whether uid is in a block the store hands out: third-party or NeoSymbian's own (NS18).
func StoreUID(uid uint32) bool {
	return uid >= FirstUID && uid <= LastUID || uid >= SystemFirstUID && uid <= SystemLastUID
}

func checkExes(m *Manifest, pkg *Package, bySrc map[string]int, heads map[string][]byte) error {
	requested := uint64(0)
	seen := map[uint32]bool{}
	for _, e := range m.Exe {
		i, ok := bySrc[e.File]
		if !ok || m.File[i].Op == "null" {
			return fmt.Errorf("[[exe]] %q is not a [[file]] src", e.File)
		}
		sid := e.UID3
		if e.SID != nil {
			sid = *e.SID
		}
		for _, uid := range []uint32{e.UID3, sid} {
			if !StoreUID(uid) {
				return fmt.Errorf("[[exe]] %q: uid3/sid %#08x is outside the store's blocks", e.File, uid)
			}
		}
		if seen[sid] {
			return fmt.Errorf("[[exe]] %q: sid %#08x is used twice", e.File, sid)
		}
		seen[sid] = true
		caps, err := capBits(e.Caps)
		if err != nil {
			return fmt.Errorf("[[exe]] %q: %w", e.File, err)
		}
		if pkg.ABI == "e32-aarch32" {
			// The E32 header stays authoritative: the manifest must say what the image says.
			h := heads[e.File]
			word := func(off int) uint32 { return binary.LittleEndian.Uint32(h[off:]) }
			if len(h) < 144 || word(16) != 0x434F5045 || (word(44)>>24)&0xF != 2 {
				return fmt.Errorf("[[exe]] %q: not an E32 image with a V-format header", e.File)
			}
			hcaps := uint64(word(140))<<32 | uint64(word(136))
			if word(0) != uid1EXE || word(8) != e.UID3 || word(128) != sid || word(132) != e.VID || hcaps != caps {
				return fmt.Errorf("[[exe]] %q: uid3, sid, vid or caps differ from the E32 header", e.File)
			}
		}
		requested |= caps
		pkg.Exes = append(pkg.Exes, Exe{File: e.File, UID3: e.UID3, SID: sid, VID: e.VID, Caps: capNames(caps)})
	}
	pkg.Capabilities = capNames(requested)
	return nil
}

// checkTargets applies NEOINST's rules: \sys\bin\ only for [[exe]] names, \resource\apps\<key>\, \private\<sid>\.
func checkTargets(m *Manifest, pkg *Package) error {
	exeNames := map[string]bool{}
	sids := map[string]bool{}
	for _, e := range pkg.Exes {
		exeNames[strings.ToLower(e.File[strings.LastIndexByte(e.File, '/')+1:])] = true
		sids[fmt.Sprintf("%08x", e.SID)] = true
	}
	for i, f := range m.File {
		if f.Op != "" && !slices.Contains(fileOps, f.Op) {
			return fmt.Errorf("[[file]] %d: op must be one of %s", i, strings.Join(fileOps, ", "))
		}
		allowed := runOptions
		if f.Op == "text" {
			allowed = textOptions
		}
		for _, o := range f.Options {
			if (f.Op != "run" && f.Op != "text") || !slices.Contains(allowed, o) {
				return fmt.Errorf("[[file]] %d: option %q does not fit op %q", i, o, f.Op)
			}
		}
		loc := targetDrive.FindStringIndex(f.Target)
		if loc == nil || len(f.Target) > 256 || strings.ContainsAny(f.Target, "/\x00*?\"<>|") {
			return fmt.Errorf("[[file]] %d: target %q must be an absolute path such as !:\\sys\\bin\\APP.EXE", i, f.Target)
		}
		parts := strings.Split(strings.ToLower(f.Target[loc[1]:]), `\`)
		for _, part := range parts {
			if part == "" || part == "." || part == ".." {
				return fmt.Errorf("[[file]] %d: target %q has an empty, '.' or '..' part", i, f.Target)
			}
		}
		switch {
		case len(parts) == 3 && parts[0] == "sys" && parts[1] == "bin" && exeNames[parts[2]]:
		case len(parts) >= 4 && parts[0] == "resource" && parts[1] == "apps" && parts[2] == pkg.Key:
		case len(parts) >= 3 && parts[0] == "private" && sids[parts[1]]:
		default:
			return fmt.Errorf("[[file]] %d: target %q is outside \\sys\\bin (an [[exe]]), \\resource\\apps\\%s\\ and \\private\\<sid>\\", i, f.Target, pkg.Key)
		}
		if parts[0] == "sys" {
			src := strings.ToLower(f.Src[strings.LastIndexByte(f.Src, '/')+1:])
			if src != parts[2] {
				return fmt.Errorf("[[file]] %d: \\sys\\bin target must keep the [[exe]] file name", i)
			}
		}
	}
	return nil
}

func checkPath(name string) error {
	if name == "" || len(name) > 255 || strings.HasPrefix(name, "/") || strings.ContainsAny(name, "\\\x00:") {
		return fmt.Errorf("bad entry name %q", name)
	}
	parts := strings.Split(strings.TrimSuffix(name, "/"), "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("bad entry name %q", name)
		}
	}
	return nil
}

func parseVersion(v string) ([3]uint32, error) {
	var out [3]uint32
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, errors.New("[package] version must be major.minor.build")
	}
	limits := [3]uint64{127, 99, 32767} // SIS/E32 version ranges, so both formats compare the same way
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil || n > limits[i] || (len(part) > 1 && part[0] == '0') {
			return out, fmt.Errorf("[package] version %q: parts must be at most %d.%d.%d", v, limits[0], limits[1], limits[2])
		}
		out[i] = uint32(n)
	}
	return out, nil
}

func capBits(names []string) (uint64, error) {
	var bits uint64
	for _, name := range names {
		i := slices.Index(sis.CapabilityNames[:], name)
		if i < 0 {
			return 0, fmt.Errorf("unknown capability %q", name)
		}
		bits |= 1 << i
	}
	return bits, nil
}

func capNames(bits uint64) []string {
	names := []string{}
	for i, name := range sis.CapabilityNames {
		if bits&(1<<i) != 0 {
			names = append(names, name)
		}
	}
	return names
}

func readAll(f *zip.File, limit int64) ([]byte, error) {
	if f.UncompressedSize64 > uint64(limit) {
		return nil, fmt.Errorf("larger than %d bytes", limit)
	}
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, limit+1))
}

func nonNil[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

// limitedBuffer keeps the first n bytes written to it (the E32 header) and drops the rest.
type limitedBuffer struct {
	b *bytes.Buffer
	n int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := l.n - l.b.Len(); room > 0 {
		l.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}
