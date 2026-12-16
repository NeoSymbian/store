// SPDX-License-Identifier: Apache-2.0

// Package sis extracts controller metadata from Symbian 9 SIS packages.
// It does not install the package or authenticate its legacy certificates.
package sis

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode/utf16"
)

const (
	MaxPackage    = 64 << 20
	maxController = 4 << 20
	maxDepth      = 16
	magic         = 0x10201a7a

	stringField             = 1
	arrayField              = 2
	compressedField         = 3
	versionField            = 4
	versionRangeField       = 5
	dateTimeField           = 8
	uidField                = 9
	languageField           = 11
	contentsField           = 12
	controllerField         = 13
	infoField               = 14
	supportedLanguagesField = 15
	prerequisitesField      = 17
	dependencyField         = 18
	certificateChainField   = 22
	fileDescriptionField    = 24
	ifField                 = 26
	elseIfField             = 27
	installBlockField       = 28
	dataField               = 30
	dataUnitField           = 31
	fileDataField           = 32
	controllerChecksumField = 34
	dataChecksumField       = 35
	blobField               = 37
	signatureChainField     = 39
	dataIndexField          = 40
	capabilitiesField       = 41
)

var little = binary.LittleEndian
var errMalformed = errors.New("malformed or truncated SIS field")

type Package struct {
	UID                   uint32         `json:"uid"`
	Version               [3]uint32      `json:"version"`
	Vendor                string         `json:"vendor"`
	Name                  string         `json:"name"`
	InstallType           string         `json:"install_type"`
	InstallFlags          uint8          `json:"install_flags"`
	Targets               []Prerequisite `json:"targets"`
	Dependencies          []Prerequisite `json:"dependencies"`
	RequestedCapabilities []string       `json:"requested_capabilities"`
	// Languages are the controller's TLanguage codes; Files and InstalledBytes count the files it installs.
	Languages      []uint32 `json:"languages,omitempty"`
	Files          int      `json:"files,omitempty"`
	InstalledBytes int64    `json:"installed_bytes,omitempty"`
	Signer         *Signer  `json:"signer,omitempty"`
}

type Prerequisite struct {
	UID   uint32    `json:"uid"`
	Names []string  `json:"names"`
	From  *[3]int32 `json:"from,omitempty"`
	To    *[3]int32 `json:"to,omitempty"`
}

type header struct {
	kind  uint32
	start int64
	size  int64
	next  int64
}

// Read validates controller references against the surrounding SIS framing.
// Executable and file payload bytes stay opaque.
func Read(reader io.ReaderAt, size int64) (Package, error) {
	if size < 24 || size > MaxPackage {
		return Package{}, fmt.Errorf("SIS package size must be between 24 and %d bytes", MaxPackage)
	}
	var uid [16]byte
	if _, err := reader.ReadAt(uid[:], 0); err != nil {
		return Package{}, err
	}
	if little.Uint32(uid[:4]) != magic {
		return Package{}, errors.New("expected a Symbian 9 SIS v2 package")
	}
	data, dataHeader, err := readContents(reader, size)
	if err != nil {
		return Package{}, fmt.Errorf("SIS contents: %w", err)
	}
	controller, rest, err := take(data, controllerField)
	if err != nil || len(rest) != 0 {
		return Package{}, fmt.Errorf("SIS controller: %w", errMalformed)
	}
	units, err := readData(reader, dataHeader)
	if err != nil {
		return Package{}, fmt.Errorf("SIS data: %w", err)
	}
	pkg, err := readController(controller, units)
	if err != nil {
		return Package{}, fmt.Errorf("SIS controller: %w", err)
	}
	if pkg.UID == 0 || pkg.UID != little.Uint32(uid[8:12]) {
		return Package{}, errors.New("SIS header and controller package UIDs do not match")
	}
	return pkg, nil
}

func readContents(reader io.ReaderAt, size int64) ([]byte, header, error) {
	contents, err := readHeader(reader, 16, size)
	if err != nil || contents.kind != contentsField || contents.next != size {
		return nil, header{}, errMalformed
	}
	end := contents.start + contents.size
	pos := contents.start
	checksumKind := uint32(controllerChecksumField - 1)
	for {
		h, err := readHeader(reader, pos, end)
		if err != nil {
			return nil, header{}, err
		}
		if h.kind == compressedField {
			if h.size < 12 || h.size > maxController+12 {
				return nil, header{}, errors.New("compressed SIS controller exceeds its size bounds")
			}
			payload, err := readHeader(reader, h.next, end)
			if err != nil || payload.kind != dataField || payload.next != end {
				return nil, header{}, errMalformed
			}
			compressed := make([]byte, h.size)
			if _, err := reader.ReadAt(compressed, h.start); err != nil {
				return nil, header{}, err
			}
			controller, err := inflate(compressed)
			return controller, payload, err
		}
		if h.kind <= checksumKind || h.kind > dataChecksumField || h.size != 2 {
			return nil, header{}, errMalformed
		}
		checksumKind = h.kind
		pos = h.next
	}
}

func readHeader(reader io.ReaderAt, offset, end int64) (header, error) {
	if offset < 0 || end-offset < 8 {
		return header{}, errMalformed
	}
	var kind [4]byte
	if _, err := reader.ReadAt(kind[:], offset); err != nil {
		return header{}, err
	}
	field, err := readArrayMember(reader, offset+4, end)
	field.kind = little.Uint32(kind[:])
	return field, err
}

// A typed field and a type-elided array member use the same length format.
func readArrayMember(reader io.ReaderAt, offset, end int64) (header, error) {
	if offset < 0 || end-offset < 4 {
		return header{}, errMalformed
	}
	var data [8]byte
	if _, err := reader.ReadAt(data[:4], offset); err != nil {
		return header{}, err
	}
	length := data[:4]
	if little.Uint32(data[:4])&0x80000000 != 0 {
		if end-offset < 8 {
			return header{}, errMalformed
		}
		if _, err := reader.ReadAt(data[4:], offset+4); err != nil {
			return header{}, err
		}
		length = data[:]
	}
	start, size, next, err := span(length, end-offset)
	if err != nil {
		return header{}, err
	}
	return header{start: offset + start, size: size, next: offset + next}, nil
}

func span(raw []byte, available int64) (start, size, next int64, err error) {
	if len(raw) < 4 {
		return 0, 0, 0, errMalformed
	}
	low := little.Uint32(raw[:4])
	start = 4
	size = int64(low)
	if low&0x80000000 != 0 {
		if len(raw) < 8 {
			return 0, 0, 0, errMalformed
		}
		start = 8
		size = int64(low&0x7fffffff) | int64(little.Uint32(raw[4:8]))<<31
	}
	if size > available-start || start > available {
		return 0, 0, 0, errMalformed
	}
	next = start + size
	padding := (4 - size%4) % 4
	if padding > available-next {
		return 0, 0, 0, errMalformed
	}
	return start, size, next + padding, nil
}

func take(data []byte, kind uint32) (value, rest []byte, err error) {
	actual, value, rest, err := takeAny(data)
	if err != nil {
		return nil, nil, err
	}
	if actual != kind {
		return nil, nil, fmt.Errorf("expected SIS field %d, found %d", kind, actual)
	}
	return value, rest, nil
}

func takeAny(data []byte) (kind uint32, value, rest []byte, err error) {
	if len(data) < 4 {
		return 0, nil, nil, errMalformed
	}
	d := data[4:]
	start, size, next, err := span(d, int64(len(d)))
	if err != nil {
		return 0, nil, nil, err
	}
	return little.Uint32(data[:4]), d[start : start+size], d[next:], nil
}

// The array field lists the element type once. Each element begins at its length.
func walkArray(data []byte, kind uint32, visit func([]byte) error) error {
	if len(data) < 4 || little.Uint32(data[:4]) != kind {
		return errMalformed
	}
	for data = data[4:]; len(data) > 0; {
		start, size, next, err := span(data, int64(len(data)))
		if err != nil {
			return err
		}
		if err := visit(data[start : start+size]); err != nil {
			return err
		}
		data = data[next:]
	}
	return nil
}

// readSequence takes fixed-order fields while leaving any scalar tail to the caller.
func readSequence(data []byte, kinds ...uint32) (values [][]byte, rest []byte, err error) {
	values = make([][]byte, len(kinds))
	for i, kind := range kinds {
		values[i], data, err = take(data, kind)
		if err != nil {
			return nil, nil, err
		}
	}
	return values, data, nil
}

func textString(data []byte) (string, error) {
	if len(data)%2 != 0 {
		return "", errMalformed
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = little.Uint16(data[i*2:])
	}
	return string(utf16.Decode(units)), nil
}

func inflate(data []byte) ([]byte, error) {
	size := little.Uint64(data[4:12])
	if size > maxController {
		return nil, errors.New("inflated SIS controller exceeds 4 MiB")
	}
	raw := data[12:]
	var plain []byte
	switch little.Uint32(data[:4]) {
	case 0:
		plain = raw
	case 1:
		source := bytes.NewReader(raw)
		reader, err := zlib.NewReader(source)
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		plain, err = io.ReadAll(io.LimitReader(reader, int64(size)+1))
		if err != nil {
			return nil, err
		}
		if source.Len() != 0 {
			return nil, errors.New("trailing compressed SIS controller data")
		}
	default:
		return nil, errors.New("unsupported SIS controller compression")
	}
	if uint64(len(plain)) != size {
		return nil, errors.New("SIS controller length does not match its header")
	}
	return plain, nil
}
