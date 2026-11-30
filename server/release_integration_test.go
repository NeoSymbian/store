// SPDX-License-Identifier: Apache-2.0

package server_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/NeoSymbian/store/server/internal/blob"
	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/db"
)

func checkClassicRelease(t *testing.T, ctx context.Context, repo *db.DB, blobs *blob.Store, client *http.Client, base string, key ed25519.PrivateKey) {
	t.Helper()
	const uid uint32 = 0xe0009012
	dir := t.TempDir()
	check(t, os.WriteFile(filepath.Join(dir, "proof.txt"), []byte("private test-only permission"), 0600))
	app := catalog.Listing{
		ID: "classic-release", DeveloperID: "sample-studio", Platform: "s60", Kind: "app", Category: "tools",
		Texts: map[string]catalog.Text{"en": {Name: "Classic Release"}},
		Release: &catalog.ReleaseInput{
			Package: "sample.sisx", Source: "test fixture", Licence: "LicenseRef-Test",
			LicenceProof: "proof.txt", ApprovedBy: "test operator", Notes: "Initial test release",
		},
	}
	manifest := catalog.Manifest{Version: 1, Apps: []catalog.Listing{app}}
	path := writeManifest(t, dir, manifest)
	original := classicFixture(uid, 1)
	packagePath := filepath.Join(dir, app.Release.Package)
	check(t, os.WriteFile(packagePath, original, 0600))
	metadataOnly := app
	metadataOnly.Release = nil
	check(t, catalog.Import(ctx, repo, blobs, writeManifest(t, dir, catalog.Manifest{Version: 1, Apps: []catalog.Listing{metadataOnly}})))
	reassigned := app
	reassigned.DeveloperID = "other-developer"
	reassignment := catalog.Manifest{Version: 1, Developers: []catalog.Developer{{ID: reassigned.DeveloperID, Name: "Other"}}, Apps: []catalog.Listing{reassigned}}
	if err := catalog.ImportWithKey(ctx, repo, blobs, writeManifest(t, dir, reassignment), key); err == nil {
		t.Fatal("the first release reassigned a metadata-only listing")
	}
	path = writeManifest(t, dir, manifest)
	check(t, catalog.ImportWithKey(ctx, repo, blobs, path, key))
	check(t, catalog.ImportWithKey(ctx, repo, blobs, path, key))

	public := key.Public().(ed25519.PublicKey)
	var headers http.Header
	_, indexBytes := signedIndex(t, client, base, headers, public)
	hash := fmt.Sprintf("%x", sha256.Sum256(original))
	var found bool
	for _, item := range decode[[]catalog.Summary](t, indexBytes) {
		if item.ID == app.ID {
			found = item.UID != nil && *item.UID == uid &&
				item.Code != nil && *item.Code == 1 &&
				item.Version != nil && *item.Version == "1.0.0" &&
				item.SHA256 != nil && *item.SHA256 == hash
		}
	}
	if !found {
		t.Fatalf("signed index missing release: %s", indexBytes)
	}

	_, detailBytes := request(t, client, base+"/v1/apps/"+app.ID, nil, 200)
	releases := decode[catalog.Detail](t, detailBytes).Releases
	if len(releases) != 1 || releases[0].Download != "/dl/"+hash || bytes.Contains(detailBytes, []byte("private test-only")) {
		t.Fatalf("incorrect release detail: %s", detailBytes)
	}
	record := releases[0].Approval
	signed := append([]byte(catalog.ApprovalDomain), record.Payload...)
	if !ed25519.Verify(public, signed, record.Signature) {
		t.Fatal("invalid detached approval")
	}
	var approval catalog.ApprovalRecord
	check(t, json.Unmarshal(record.Payload, &approval))
	if approval.AppID != app.ID || approval.UID != uid || approval.SHA256 != hash || approval.Size != int64(len(original)) ||
		approval.ID != releases[0].ID || approval.ApprovedSystemCaps == nil || len(approval.ApprovedSystemCaps) != 0 {
		t.Fatalf("incorrect approval: %+v", approval)
	}
	url := base + releases[0].Download
	h, first := request(t, client, url, http.Header{"Range": {"bytes=0-15"}}, 206)
	_, rest := request(t, client, url, http.Header{"Range": {"bytes=16-"}, "If-Range": {h.Get("ETag")}}, 206)
	if !bytes.Equal(append(first, rest...), original) || h.Get("ETag") != "\""+hash+"\"" || h.Get("Accept-Ranges") != "bytes" {
		t.Fatal("resumed download or ETag does not match original")
	}
	_, body := request(t, client, url, http.Header{"Range": {"bytes=0-15"}, "If-Range": {"\"stale\""}}, 200)
	if !bytes.Equal(original, body) {
		t.Fatal("If-Range mismatch did not return the full package")
	}
	request(t, client, url, http.Header{"Range": {"bytes=999999-"}}, 416)
	head, err := client.Head(url)
	check(t, err)
	check(t, head.Body.Close())
	if head.StatusCode != 200 || head.ContentLength != int64(len(original)) {
		t.Fatalf("head of package: %s, length %d", head.Status, head.ContentLength)
	}
	_, suffix := request(t, client, url, http.Header{"Range": {"bytes=-12"}}, 206)
	if !bytes.Equal(suffix, original[len(original)-12:]) {
		t.Fatal("suffix range does not match original")
	}

	upgrade := classicFixture(uid, 2)
	check(t, os.WriteFile(packagePath, upgrade, 0600))
	check(t, catalog.ImportWithKey(ctx, repo, blobs, path, key))
	_, detailBytes = request(t, client, base+"/v1/apps/"+app.ID, nil, 200)
	releases = decode[catalog.Detail](t, detailBytes).Releases
	if len(releases) != 2 || releases[0].Code != 2 || releases[0].Version != "2.0.0" || releases[1].Code != 1 {
		t.Fatalf("release history does not contain the monotonic upgrade: %s", detailBytes)
	}
	// A different version payload with a duplicate version or lower version
	// must not displace the current release.
	conflict := classicFixtureWithName(uid, 2, "Another Release")
	check(t, os.WriteFile(packagePath, conflict, 0600))
	if err := catalog.ImportWithKey(ctx, repo, blobs, path, key); err == nil {
		t.Fatal("different bytes at the same version were accepted")
	}
	check(t, os.WriteFile(packagePath, classicFixture(uid, 0), 0600))
	if err := catalog.ImportWithKey(ctx, repo, blobs, path, key); err == nil {
		t.Fatal("new downgrade was accepted")
	}
	check(t, os.WriteFile(packagePath, original, 0600))
	check(t, catalog.ImportWithKey(ctx, repo, blobs, path, key))
	_, detailBytes = request(t, client, base+"/v1/apps/"+app.ID, nil, 200)
	releases = decode[catalog.Detail](t, detailBytes).Releases
	if len(releases) != 2 || releases[0].Version != "2.0.0" {
		t.Fatalf("reimport of the original changed the current release: %s", detailBytes)
	}

	// A later manifest can update listing metadata without detaching its release.
	app.Release = nil
	manifest.Apps[0] = app
	check(t, catalog.Import(ctx, repo, blobs, writeManifest(t, dir, manifest)))
	request(t, client, url, nil, 200)
	app.Status = "draft"
	manifest.Apps[0] = app
	check(t, catalog.Import(ctx, repo, blobs, writeManifest(t, dir, manifest)))
	request(t, client, url, nil, 404)
	request(t, client, base+"/v1/apps/"+app.ID, nil, 404)

	// Even an object uploaded to the bucket remains private without an approved row.
	orphan := []byte("orphan-package-object")
	orphanHash := fmt.Sprintf("%x", sha256.Sum256(orphan))
	check(t, blobs.Put(ctx, catalog.Media{SHA256: orphanHash, Size: int64(len(orphan)), MIME: catalog.PackageMIME}, bytes.NewReader(orphan)))
	request(t, client, base+"/dl/"+orphanHash, nil, 404)
}

func classicFixture(uid, major uint32) []byte {
	return classicFixtureWithName(uid, major, "Classic Release")
}

func classicFixtureWithName(uid, major uint32, title string) []byte {
	field := func(kind uint32, payload ...[]byte) []byte {
		content := bytes.Join(payload, nil)
		result := binary.LittleEndian.AppendUint32(nil, kind)
		result = binary.LittleEndian.AppendUint32(result, uint32(len(content)))
		result = append(result, content...)
		return append(result, make([]byte, -len(content)&3)...)
	}
	str := func(s string) []byte {
		result := []byte{}
		for _, c := range utf16.Encode([]rune(s)) {
			result = binary.LittleEndian.AppendUint16(result, c)
		}
		return field(1, result)
	}
	word := func(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }
	array := func(kind uint32, elems ...[]byte) []byte {
		result := word(kind)
		for _, elem := range elems {
			result = append(result, elem[4:]...)
		}
		return field(2, result)
	}
	name := str(title)
	vendor := str("Fixture Studio")
	date := field(8, field(6, []byte{0xea, 0x07, 0, 1}), field(7, []byte{0, 0, 0}))
	information := field(14, field(9, word(uid)), vendor, array(1, name), array(1, vendor),
		field(4, word(major), word(0), word(0)), date, []byte{0, 0})
	payload := []byte("A fixture file")
	file := field(24, str(`!:\sys\bin\fixture.exe`), str(""), field(25, word(1), field(36, make([]byte, 20))),
		word(1), word(0), binary.LittleEndian.AppendUint64(nil, uint64(len(payload))),
		binary.LittleEndian.AppendUint64(nil, uint64(len(payload))), word(0))
	controller := field(13, information, field(15, array(16)), field(16, array(11, field(11, word(1)))),
		field(17, array(18), array(18)), field(19, array(20)), field(28, array(24, file), array(13), array(26)), field(40, word(0)))
	compressed := field(3, word(0), binary.LittleEndian.AppendUint64(nil, uint64(len(controller))), controller)
	data := field(30, array(31, field(31, array(32, field(32,
		field(3, word(0), binary.LittleEndian.AppendUint64(nil, uint64(len(payload))), payload))))))
	header := append(word(0x10201a7a), word(0)...)
	header = append(header, word(uid)...)
	header = append(header, word(0)...)
	return append(header, field(12, compressed, data)...)
}
