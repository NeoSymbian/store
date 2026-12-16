// SPDX-License-Identifier: Apache-2.0

package sis

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	logoField       = 23
	hashField       = 25
	expressionField = 29
	signatureField  = 36

	opInstall = 1
	opRun     = 2
	opText    = 4
	opNull    = 8
)

var installTypes = [...]string{"SA", "SP", "PU", "PA", "PP"}

var CapabilityNames = [...]string{
	"TCB", "CommDD", "PowerMgmt", "MultimediaDD", "ReadDeviceData",
	"WriteDeviceData", "DRM", "TrustedUI", "ProtServ", "DiskAdmin",
	"NetworkControl", "AllFiles", "SwEvent", "NetworkServices", "LocalServices",
	"ReadUserData", "WriteUserData", "Location", "SurroundingsDD", "UserEnvironment",
}

// Signer is an informational subject from legacy certificate data.
type Signer struct {
	Subject   string    `json:"subject"`
	ExpiresAt time.Time `json:"expires_at"`
}

type controllerFields struct {
	info, languages, prerequisites, install, logo, chain, index []byte
}

type packageFiles struct {
	units      [][]fileFrame
	caps       uint64
	hasInstall bool
	files      int
	bytes      int64
}

func readController(controller []byte, units [][]fileFrame) (Package, error) {
	fields, err := splitController(controller)
	if err != nil {
		return Package{}, err
	}
	pkg, err := readInfo(fields.info)
	if err != nil {
		return Package{}, fmt.Errorf("SISInfo: %w", err)
	}
	pkg.Targets, pkg.Dependencies, err = readPrerequisites(fields.prerequisites)
	if err != nil {
		return Package{}, fmt.Errorf("prerequisites: %w", err)
	}
	files := packageFiles{units: units}
	if err := files.walkController(fields, 0, 0); err != nil {
		return Package{}, fmt.Errorf("install block: %w", err)
	}
	if pkg.InstallType == "SA" && !files.hasInstall {
		return Package{}, errors.New("SIS full application has no installable file payload")
	}
	pkg.RequestedCapabilities = capabilities(files.caps)
	pkg.Files, pkg.InstalledBytes = files.files, files.bytes
	// Display only: a malformed list leaves Languages empty rather than refusing the package.
	pkg.Languages, _ = readLanguages(fields.languages)
	pkg.Signer = readSigner(fields.chain)
	return pkg, nil
}

func splitController(controller []byte) (controllerFields, error) {
	var fields controllerFields
	for len(controller) > 0 {
		kind, value, rest, err := takeAny(controller)
		if err != nil {
			return controllerFields{}, err
		}
		var target *[]byte
		switch kind {
		case infoField:
			target = &fields.info
		case supportedLanguagesField:
			target = &fields.languages
		case prerequisitesField:
			target = &fields.prerequisites
		case installBlockField:
			target = &fields.install
		case logoField:
			target = &fields.logo
		case signatureChainField:
			if fields.chain == nil {
				fields.chain = value
			}
		case dataIndexField:
			target = &fields.index
		}
		if target != nil {
			if *target != nil {
				return controllerFields{}, fmt.Errorf("duplicate SIS controller field %d", kind)
			}
			*target = value
		}
		controller = rest
	}
	return fields, nil
}

func (p *packageFiles) walkController(fields controllerFields, parentUnit, depth int) error {
	if len(fields.index) != 4 {
		return errors.New("missing or malformed SIS controller data index")
	}
	// As in ProcessControllerL, the embedded controller's index is relative
	// to the absolute data-unit index of its enclosing controller.
	unit := uint64(parentUnit) + uint64(little.Uint32(fields.index))
	if unit >= uint64(len(p.units)) {
		return fmt.Errorf("SIS controller data unit %d is out of range", unit)
	}
	if fields.logo != nil {
		logo, rest, err := take(fields.logo, fileDescriptionField)
		if err != nil || len(rest) != 0 {
			return errMalformed
		}
		if err := p.readFile(logo, p.units[unit], true); err != nil {
			return fmt.Errorf("SIS logo: %w", err)
		}
	}
	return p.readInstallBlock(fields.install, int(unit), depth)
}

func readInfo(data []byte) (Package, error) {
	fields, rest, err := readSequence(data, uidField, stringField, arrayField, arrayField, versionField, dateTimeField)
	if err != nil {
		return Package{}, err
	}
	if len(fields[0]) != 4 || len(rest) != 2 || int(rest[0]) >= len(installTypes) {
		return Package{}, errMalformed
	}
	version, err := versionTriple(fields[4])
	if err != nil {
		return Package{}, err
	}
	vendor, err := textString(fields[1])
	if err != nil || strings.TrimSpace(vendor) == "" || strings.ContainsRune(vendor, 0) {
		return Package{}, errMalformed
	}
	names, err := decodeNames(fields[2])
	if err != nil {
		return Package{}, err
	}
	if _, err := decodeNames(fields[3]); err != nil {
		return Package{}, err
	}
	pkg := Package{
		UID:          little.Uint32(fields[0]),
		Vendor:       vendor,
		InstallType:  installTypes[rest[0]],
		InstallFlags: rest[1],
	}
	for i, part := range version {
		if part < 0 {
			return Package{}, errMalformed
		}
		pkg.Version[i] = uint32(part)
	}
	if len(names) != 0 {
		pkg.Name = names[0]
	}
	return pkg, nil
}

func versionTriple(data []byte) ([3]int32, error) {
	if len(data) != 12 {
		return [3]int32{}, errMalformed
	}
	return [3]int32{
		int32(little.Uint32(data[0:4])),
		int32(little.Uint32(data[4:8])),
		int32(little.Uint32(data[8:12])),
	}, nil
}

func decodeNames(data []byte) ([]string, error) {
	names := []string{}
	err := walkArray(data, stringField, func(raw []byte) error {
		name, err := textString(raw)
		if err != nil {
			return err
		}
		names = append(names, name)
		return nil
	})
	return names, err
}

// readLanguages reads SupportedLanguages: an array of Language fields, one TLanguage code each.
func readLanguages(data []byte) ([]uint32, error) {
	if data == nil {
		return nil, nil
	}
	array, rest, err := take(data, arrayField)
	if err != nil || len(rest) != 0 {
		return nil, errMalformed
	}
	var languages []uint32
	err = walkArray(array, languageField, func(raw []byte) error {
		if len(raw) != 4 {
			return errMalformed
		}
		languages = append(languages, little.Uint32(raw))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return languages, nil
}

func readPrerequisites(data []byte) (targets, dependencies []Prerequisite, err error) {
	fields, rest, err := readSequence(data, arrayField, arrayField)
	if err != nil || len(rest) != 0 {
		return nil, nil, errMalformed
	}
	targets, err = readDependencyArray(fields[0])
	if err != nil {
		return nil, nil, err
	}
	dependencies, err = readDependencyArray(fields[1])
	return targets, dependencies, err
}

func readDependencyArray(data []byte) ([]Prerequisite, error) {
	result := []Prerequisite{}
	err := walkArray(data, dependencyField, func(dependency []byte) error {
		uid, rest, err := take(dependency, uidField)
		if err != nil || len(uid) != 4 {
			return errMalformed
		}
		item := Prerequisite{UID: little.Uint32(uid)}
		if len(rest) >= 4 && little.Uint32(rest) == versionRangeField {
			rangeField, remaining, err := take(rest, versionRangeField)
			if err != nil {
				return err
			}
			rest = remaining
			item.From, item.To, err = readVersionRange(rangeField)
			if err != nil {
				return err
			}
		}
		names, rest, err := take(rest, arrayField)
		if err != nil || len(rest) != 0 {
			return errMalformed
		}
		item.Names, err = decodeNames(names)
		if err != nil {
			return err
		}
		result = append(result, item)
		return nil
	})
	return result, err
}

func readVersionRange(data []byte) (from, to *[3]int32, err error) {
	low, rest, err := take(data, versionField)
	if err != nil {
		return nil, nil, err
	}
	start, err := versionTriple(low)
	if err != nil || len(rest) == 0 {
		return &start, nil, err
	}
	high, rest, err := take(rest, versionField)
	if err != nil || len(rest) != 0 {
		return nil, nil, errMalformed
	}
	end, err := versionTriple(high)
	return &start, &end, err
}

func (p *packageFiles) readInstallBlock(data []byte, unit, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("SIS install blocks exceed %d levels", maxDepth)
	}
	parts, rest, err := readSequence(data, arrayField, arrayField, arrayField)
	if err != nil || len(rest) != 0 {
		return errMalformed
	}
	if err := walkArray(parts[0], fileDescriptionField, func(raw []byte) error {
		return p.readFile(raw, p.units[unit], false)
	}); err != nil {
		return err
	}
	if err := walkArray(parts[1], controllerField, func(raw []byte) error {
		fields, err := splitController(raw)
		if err != nil {
			return err
		}
		return p.walkController(fields, unit, depth+1)
	}); err != nil {
		return err
	}
	return walkArray(parts[2], ifField, func(raw []byte) error {
		parts, rest, err := readSequence(raw, expressionField, installBlockField, arrayField)
		if err != nil || len(rest) != 0 {
			return errMalformed
		}
		if err := p.readInstallBlock(parts[1], unit, depth+1); err != nil {
			return err
		}
		return walkArray(parts[2], elseIfField, func(branch []byte) error {
			fields, rest, err := readSequence(branch, expressionField, installBlockField)
			if err != nil || len(rest) != 0 {
				return errMalformed
			}
			return p.readInstallBlock(fields[1], unit, depth+1)
		})
	})
}

func (p *packageFiles) readFile(data []byte, files []fileFrame, logo bool) error {
	// FileDescription ends with operation, options, two lengths and data index.
	const scalarBytes = 28
	if len(data) < scalarBytes {
		return errMalformed
	}
	scalars := data[len(data)-scalarBytes:]
	fields, rest, err := readSequence(data[:len(data)-scalarBytes], stringField, stringField)
	if err != nil || len(fields[0])%2 != 0 || len(fields[1])%2 != 0 {
		return errMalformed
	}

	if len(rest) >= 4 && little.Uint32(rest) == capabilitiesField {
		raw, remaining, err := take(rest, capabilitiesField)
		if err != nil || len(raw) > 8 {
			return errMalformed
		}
		for i, value := range raw {
			p.caps |= uint64(value) << (i * 8)
		}
		rest = remaining
	}
	_, rest, err = take(rest, hashField)
	if err != nil || len(rest) != 0 {
		return errMalformed
	}

	target := len(fields[0]) != 0
	op := little.Uint32(scalars[:4])
	if op == 0 {
		// Some makesis builds wrote 0; the 2010 installer copies every file that isn't FN, so 0 installs like 1.
		op = opInstall
	}
	want := fileFrame{compressed: little.Uint64(scalars[8:16]), uncompressed: little.Uint64(scalars[16:24])}
	switch op {
	case opNull:
		if logo || want != (fileFrame{}) {
			return errors.New("SIS remove-file entry unexpectedly declares data")
		}
		return nil
	case opRun:
		// Control-only run entries can have an empty target and no bytes.
		if !logo && !target && want == (fileFrame{}) {
			return nil
		}
	case opInstall:
		if !target {
			return errors.New("SIS install-file entry has no target")
		}
	case opText:
	default:
		return fmt.Errorf("unsupported SIS file operation %d", op)
	}

	index := little.Uint32(scalars[24:])
	if uint64(index) >= uint64(len(files)) {
		return fmt.Errorf("SIS file index %d is out of range", index)
	}
	if files[index] != want {
		return fmt.Errorf("SIS file %d lengths do not match its FileData framing", index)
	}
	if !logo && target && want.uncompressed > 0 && (op == opInstall || op == opRun) {
		p.hasInstall = true
	}
	if !logo && op == opInstall {
		p.files++
		p.bytes += int64(min(want.uncompressed, MaxPackage<<4)) // display only; bounded so a forged size can't overflow
	}
	return nil
}

func capabilities(bits uint64) []string {
	names := []string{}
	for i := 0; bits != 0; i, bits = i+1, bits>>1 {
		if bits&1 == 0 {
			continue
		}
		if i < len(CapabilityNames) {
			names = append(names, CapabilityNames[i])
		} else {
			names = append(names, fmt.Sprintf("Capability(%d)", i))
		}
	}
	return names
}

func readSigner(chain []byte) *Signer {
	fields, _, err := readSequence(chain, arrayField, certificateChainField)
	if err != nil || len(fields[0]) < 4 || little.Uint32(fields[0]) != signatureField {
		return nil
	}
	der, _, err := take(fields[1], blobField)
	if err != nil {
		return nil
	}
	var first asn1.RawValue
	if _, err := asn1.Unmarshal(der, &first); err != nil {
		return nil
	}
	cert, err := x509.ParseCertificate(first.FullBytes)
	if err != nil {
		return nil
	}
	subject := cert.Subject.CommonName
	if subject == "" && len(cert.Subject.Organization) != 0 {
		subject = cert.Subject.Organization[0]
	}
	return &Signer{Subject: subject, ExpiresAt: cert.NotAfter.UTC()}
}
