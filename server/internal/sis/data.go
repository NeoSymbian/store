// SPDX-License-Identifier: Apache-2.0

package sis

import (
	"errors"
	"fmt"
	"io"
)

const (
	maxDataUnits   = 4096
	maxFileRecords = 64 << 10
	// The pinned SIS reader limits the CCompressed uncompressed length to < KMaxTInt/2.
	maxUncompressedFile = (1 << 30) - 1
)

type fileFrame struct {
	compressed   uint64
	uncompressed uint64
}

// readData walks the headers in SISData without reading file bytes. The array
// counts and lengths are bounded before storing any file references.
func readData(reader io.ReaderAt, payload header) ([][]fileFrame, error) {
	units := [][]fileFrame{}
	fileCount := 0
	err := readFileArray(reader, payload, dataUnitField, func(unit header) error {
		if len(units) >= maxDataUnits {
			return errors.New("too many SIS data units")
		}
		var files []fileFrame
		err := readFileArray(reader, unit, fileDataField, func(file header) error {
			if fileCount >= maxFileRecords {
				return errors.New("too many SIS file records")
			}
			fileCount++
			frame, err := readFileFrame(reader, file)
			if err != nil {
				return fmt.Errorf("data unit %d file %d: %w", len(units), len(files), err)
			}
			files = append(files, frame)
			return nil
		})
		if err != nil {
			return err
		}
		units = append(units, files)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(units) == 0 {
		return nil, errors.New("SIS package has no data units")
	}
	return units, nil
}

func readFileArray(reader io.ReaderAt, container header, kind uint32, visit func(header) error) error {
	end := container.start + container.size
	array, err := readHeader(reader, container.start, end)
	if err != nil || array.kind != arrayField || array.size < 4 || array.next != end {
		return errMalformed
	}
	var elementType [4]byte
	if _, err := reader.ReadAt(elementType[:], array.start); err != nil {
		return err
	}
	if little.Uint32(elementType[:]) != kind {
		return errMalformed
	}
	for pos, end := array.start+4, array.start+array.size; pos < end; {
		item, err := readArrayMember(reader, pos, end)
		if err != nil {
			return err
		}
		if err := visit(item); err != nil {
			return err
		}
		pos = item.next
	}
	return nil
}

func readFileFrame(reader io.ReaderAt, file header) (fileFrame, error) {
	end := file.start + file.size
	data, err := readHeader(reader, file.start, end)
	if err != nil || data.kind != compressedField || data.size < 12 || data.next != end {
		return fileFrame{}, errMalformed
	}
	var prefix [12]byte
	if _, err := reader.ReadAt(prefix[:], data.start); err != nil {
		return fileFrame{}, err
	}
	frame := fileFrame{compressed: uint64(data.size - 12), uncompressed: little.Uint64(prefix[4:])}
	if frame.uncompressed >= maxUncompressedFile {
		return fileFrame{}, errors.New("SIS uncompressed file length exceeds the platform limit")
	}
	switch little.Uint32(prefix[:4]) {
	case 0:
		if frame.compressed != frame.uncompressed {
			return fileFrame{}, errors.New("uncompressed SIS file length does not match its header")
		}
	case 1:
		if frame.compressed < 8 {
			return fileFrame{}, errors.New("compressed SIS payload is truncated")
		}
	default:
		return fileFrame{}, errors.New("unsupported SIS file compression")
	}
	return frame, nil
}
