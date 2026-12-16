// SPDX-License-Identifier: Apache-2.0

package sis

import (
	"bytes"
	"compress/zlib"
	"slices"
	"testing"
	"unicode/utf16"
)

const testUID = 0xe0008a68

func TestController(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		data := makePackage(t, compressed, testUID, packageController(fileBlock()))
		pkg, err := Read(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		if pkg.UID != testUID || pkg.Version != [3]uint32{1, 2, 37} ||
			pkg.Name != "Example" || pkg.Vendor != "Vendor" || pkg.InstallType != "SA" {
			t.Fatalf("unexpected identity: %#v", pkg)
		}
		if !slices.Equal(pkg.RequestedCapabilities, []string{"NetworkServices", "Capability(36)"}) {
			t.Errorf("unexpected capabilities: %v", pkg.RequestedCapabilities)
		}
		if len(pkg.Targets) != 1 || pkg.Targets[0].UID != 0x20022e6d ||
			pkg.Targets[0].From == nil || *pkg.Targets[0].From != [3]int32{1, -1, -1} ||
			pkg.Targets[0].To != nil || !slices.Equal(pkg.Targets[0].Names, []string{"Symbian^3"}) {
			t.Errorf("unexpected target: %#v", pkg.Targets)
		}
	}
}

func TestLanguagesAndFileSummary(t *testing.T) {
	file := slices.Concat(wrap(stringField, utf16Bytes("c:\\data\\x.txt")), wrap(stringField, nil),
		wrap(hashField, nil), words(opInstall, 0, 4, 0, 4, 0, 0))
	block := slices.Concat(list(fileDescriptionField, file, file), list(controllerField), list(ifField))
	languages := wrap(supportedLanguagesField, list(languageField, words(1), words(93)))
	data := makePackage(t, false, testUID, packageControllerWith(block, languages))
	pkg, err := Read(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pkg.Languages, []uint32{1, 93}) || pkg.Files != 2 || pkg.InstalledBytes != 8 {
		t.Fatalf("languages %v, %d files, %d bytes", pkg.Languages, pkg.Files, pkg.InstalledBytes)
	}
	data = makePackage(t, false, testUID, packageControllerWith(fileBlock(), wrap(supportedLanguagesField, words(7))))
	if pkg, err = Read(bytes.NewReader(data), int64(len(data))); err != nil || pkg.Languages != nil {
		t.Fatalf("a malformed language list must only leave Languages empty: %v %v", pkg.Languages, err)
	}
}

func TestOperationZeroInstalls(t *testing.T) {
	file := slices.Concat(wrap(stringField, utf16Bytes("c:\\resource\\apps\\x.r01")), wrap(stringField, nil),
		wrap(hashField, nil), words(0, 0, 4, 0, 4, 0, 0))
	block := slices.Concat(list(fileDescriptionField, file), list(controllerField), list(ifField))
	data := makePackage(t, false, testUID, packageController(block))
	pkg, err := Read(bytes.NewReader(data), int64(len(data)))
	if err != nil || pkg.Files != 1 || pkg.InstalledBytes != 4 {
		t.Fatalf("operation 0: %v, %d files, %d bytes", err, pkg.Files, pkg.InstalledBytes)
	}
}

func TestRejectInvalidPackage(t *testing.T) {
	valid := makePackage(t, false, testUID, packageController(fileBlock()))
	largeController := slices.Clone(valid)
	// UID header, SISContents header, SISCompressed header and algorithm.
	little.PutUint64(largeController[36:44], maxController+1)
	deepBlock := fileBlock()
	for range maxDepth + 1 {
		branch := slices.Concat(wrap(expressionField, nil), wrap(installBlockField, deepBlock), list(elseIfField))
		deepBlock = slices.Concat(list(fileDescriptionField), list(controllerField), list(ifField, branch))
	}
	tests := map[string][]byte{
		"UID mismatch":            makePackage(t, false, testUID+1, packageController(fileBlock())),
		"truncated":               valid[:len(valid)-4],
		"trailing data":           append(slices.Clone(valid), 0),
		"large controller":        largeController,
		"recursive blocks":        makePackage(t, false, testUID, packageController(deepBlock)),
		"missing data units":      makePackageWithData(t, false, testUID, packageController(fileBlock()), list(dataUnitField)),
		"empty file array":        makePackageWithData(t, false, testUID, packageController(fileBlock()), list(dataUnitField, list(fileDataField))),
		"wrong file index":        makePackage(t, false, testUID, packageController(fileBlockWithIndex(1, 4))),
		"mismatched file lengths": makePackage(t, false, testUID, packageController(fileBlockWithIndex(0, 5))),
		"missing file payload": makePackageWithData(t, false, testUID, packageController(fileBlock()),
			list(dataUnitField, list(fileDataField, wrap(compressedField, append(words(0, 20, 0), 'a'))))),
		"no installable file": makePackage(t, false, testUID, packageController(slices.Concat(
			list(fileDescriptionField), list(controllerField), list(ifField),
		))),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Read(bytes.NewReader(data), int64(len(data))); err == nil {
				t.Fatal("accepted malformed SIS package")
			}
		})
	}
}

func TestEmbeddedControllerDataIndex(t *testing.T) {
	embedded := func(block []byte) []byte {
		return slices.Concat(wrap(installBlockField, block), wrap(dataIndexField, words(1)))
	}
	withChild := func(controller []byte) []byte {
		return slices.Concat(list(fileDescriptionField), list(controllerField, controller), list(ifField))
	}
	controller := packageController(withChild(embedded(withChild(embedded(fileBlock())))))
	dataUnit := list(fileDataField, wrap(compressedField, append(words(0, 4, 0), []byte("file")...)))
	emptyUnit := list(fileDataField)
	raw := makePackageWithData(t, false, testUID, controller, list(dataUnitField, emptyUnit, emptyUnit, dataUnit))
	if _, err := Read(bytes.NewReader(raw), int64(len(raw))); err != nil {
		t.Fatal(err)
	}
	raw = makePackageWithData(t, false, testUID, controller, list(dataUnitField, emptyUnit, dataUnit))
	if _, err := Read(bytes.NewReader(raw), int64(len(raw))); err == nil {
		t.Fatal("accepted embedded controller with an out-of-range absolute data index")
	}
}

func fileBlock() []byte {
	return fileBlockWithIndex(0, 4)
}

func fileBlockWithIndex(index, length uint32) []byte {
	file := slices.Concat(wrap(stringField, utf16Bytes("c:\\sys\\bin\\App.exe")),
		wrap(stringField, nil), wrap(capabilitiesField, words(1<<13, 1<<4)),
		wrap(hashField, nil), words(opInstall, 0, length, 0, length, 0, index))
	return slices.Concat(list(fileDescriptionField, file), list(controllerField), list(ifField))
}

func packageController(install []byte) []byte {
	return packageControllerWith(install, nil)
}

// packageControllerWith adds SupportedLanguages after SISInfo, where the controller keeps it.
func packageControllerWith(install, languages []byte) []byte {
	info := slices.Concat(
		wrap(uidField, words(testUID)), wrap(stringField, utf16Bytes("Vendor")),
		list(stringField, utf16Bytes("Example")), list(stringField, utf16Bytes("Vendor")),
		wrap(versionField, words(1, 2, 37)), wrap(dateTimeField, nil), []byte{0, 0},
	)
	target := slices.Concat(
		wrap(uidField, words(0x20022e6d)),
		wrap(versionRangeField, wrap(versionField, words(1, 0xffffffff, 0xffffffff))),
		list(stringField, utf16Bytes("Symbian^3")),
	)
	return wrap(controllerField, slices.Concat(
		wrap(infoField, info), languages, wrap(prerequisitesField, slices.Concat(list(dependencyField, target), list(dependencyField))),
		wrap(installBlockField, install), wrap(dataIndexField, words(0)),
	))
}

func makePackage(t *testing.T, compressed bool, uid uint32, controller []byte) []byte {
	t.Helper()
	data := list(dataUnitField, list(fileDataField, wrap(compressedField, append(words(0, 4, 0), []byte("file")...))))
	return makePackageWithData(t, compressed, uid, controller, data)
}

func makePackageWithData(t *testing.T, compressed bool, uid uint32, controller, data []byte) []byte {
	t.Helper()
	var header [12]byte
	little.PutUint64(header[4:], uint64(len(controller)))
	if compressed {
		var zipped bytes.Buffer
		zipper := zlib.NewWriter(&zipped)
		if _, err := zipper.Write(controller); err != nil {
			t.Fatal(err)
		}
		if err := zipper.Close(); err != nil {
			t.Fatal(err)
		}
		little.PutUint32(header[:], 1)
		controller = zipped.Bytes()
	}
	return slices.Concat(words(magic, 0, uid, 0), wrap(contentsField, slices.Concat(
		wrap(compressedField, slices.Concat(header[:], controller)), wrap(dataField, data),
	)))
}

func wrap(kind uint32, data []byte) []byte {
	return slices.Concat(words(kind), sized(data))
}

func list(kind uint32, elements ...[]byte) []byte {
	data := words(kind)
	for _, element := range elements {
		data = append(data, sized(element)...)
	}
	return wrap(arrayField, data)
}

func sized(data []byte) []byte {
	return slices.Concat(words(uint32(len(data))), data, make([]byte, (4-len(data)%4)%4))
}

func words(values ...uint32) []byte {
	out := make([]byte, 0, 4*len(values))
	for _, value := range values {
		out = little.AppendUint32(out, value)
	}
	return out
}

func utf16Bytes(value string) []byte {
	var out []byte
	for _, unit := range utf16.Encode([]rune(value)) {
		out = little.AppendUint16(out, unit)
	}
	return out
}
