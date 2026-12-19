// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"archive/zip"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/NeoSymbian/store/server/internal/npk"
)

const ApprovalDomain = "neostore-sis-approval-v1\x00"
const PackageMIME = "application/vnd.symbian.install"
const NPKMIME = "application/vnd.neosymbian.npk"

// DefaultABI is what today's phones run (NS15); SIS releases are always this ABI.
const DefaultABI = "e32-aarch32"

// Channels a release can be in (NS18). Dev phones see both, everyone else only stable.
const (
	ChannelStable = "stable"
	ChannelDev    = "dev"
)

// Target is what a phone can run: its ABI, its device ("" = any), its channel and its neoui protocol
// (nil = don't filter by protocol).
type Target struct {
	ABI, Device, Channel string
	Protocol             []int32
	// Tests are the apps whose invite codes the request carried (X-Neo-Tests, ST19): their Dev releases show on any
	// channel.
	Tests []string
}

// UserCapabilities are granted after the consent screen (NS07); every other capability needs store review.
var UserCapabilities = []string{"NetworkServices", "LocalServices", "ReadUserData", "WriteUserData", "Location", "UserEnvironment"}

// SystemCapabilities returns the requested capabilities that only review can grant, in request order.
func SystemCapabilities(requested []string) []string {
	out := []string{}
	for _, c := range requested {
		if !slices.Contains(UserCapabilities, c) {
			out = append(out, c)
		}
	}
	return out
}

type ReleaseInput struct {
	Package      string `json:"package"`
	Source       string `json:"source"`
	Licence      string `json:"licence"`
	LicenceProof string `json:"licence_proof"`
	ApprovedBy   string `json:"approved_by"`
	Notes        string `json:"notes"`
	// ST17: a CI upload's source that the store could not check (an API token's X-Neo-Source).
	SourceUnverified bool `json:"source_unverified,omitempty"`
	// ST20: the channel an imported release goes to ("" = stable) and a classic release's grade (NS24).
	Channel string  `json:"channel,omitempty"`
	Compat  *Compat `json:"compat,omitempty"`
	// The system capabilities the owner approves for this import (NS07); only those the package requests count.
	ApprovedSystemCaps []string `json:"approved_system_caps,omitempty"`
}

type PreparedRelease struct {
	Format       string
	SHA256       string
	Size         int64
	UID          uint32
	Version      [3]uint32
	Vendor       string
	Metadata     json.RawMessage
	Capabilities []string
	Input        ReleaseInput
	Proof        []byte
	// .npk only: Code from the manifest (SIS codes are assigned), the neoui key, the signer and every EXE's SID.
	ABI       string
	Devices   []string
	Code      uint64
	Key       string
	SignerKey string
	SIDs      []uint32
	// .npk only: the neoui protocol the package needs ([requires] protocol, "" = any) and the channel it goes to
	// (NS18: "" = stable).
	Protocol string
	Channel  string
	// Set by review: the system capabilities the admin approved (NS07).
	ApprovedSystemCaps []string
	// .npk only: the English name, caption and group, and the [app] icon's bytes (nil = none), for a listing the
	// store makes from the package (ST16).
	Name, Caption, Group string
	Icon                 []byte
}

func (r PreparedRelease) Media() Media {
	if r.Format == "npk" {
		return Media{SHA256: r.SHA256, Size: r.Size, MIME: NPKMIME}
	}
	return Media{SHA256: r.SHA256, Size: r.Size, MIME: PackageMIME}
}

func prepareNPK(r io.ReaderAt, size int64, digest string) (PreparedRelease, error) {
	pkg, err := npk.Read(r, size)
	if err != nil {
		return PreparedRelease{}, err
	}
	metadata, err := json.Marshal(pkg)
	if err != nil {
		return PreparedRelease{}, err
	}
	sids := make([]uint32, 0, len(pkg.Exes))
	for _, e := range pkg.Exes {
		sids = append(sids, e.SID, e.UID3)
	}
	icon, err := npkEntry(r, size, pkg.Icon)
	if err != nil {
		return PreparedRelease{}, err
	}
	en := pkg.Texts["en"]
	return PreparedRelease{
		Format: "npk", SHA256: digest, Size: size, UID: pkg.UID, Version: pkg.Version, Vendor: pkg.Vendor,
		Metadata: metadata, Capabilities: pkg.Capabilities, ABI: pkg.ABI, Devices: pkg.Devices, Code: pkg.Code,
		Key: pkg.Key, SignerKey: pkg.SignerKey, SIDs: sids, Protocol: pkg.Protocol,
		Name: en.Name, Caption: en.Caption, Group: en.Group, Icon: icon,
	}, nil
}

// npkEntry reads one entry of a checked package (nil for name ""), at most MaxImageBytes.
func npkEntry(r io.ReaderAt, size int64, name string) ([]byte, error) {
	if name == "" {
		return nil, nil
	}
	z, err := zip.NewReader(r, size)
	if err != nil {
		return nil, err
	}
	f, err := z.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxImageBytes+1))
	if err == nil && len(data) > MaxImageBytes {
		err = fmt.Errorf("the package's icon is over %d bytes", MaxImageBytes)
	}
	return data, err
}

type Release struct {
	ID           int64    `json:"id"`
	UID          uint32   `json:"uid"`
	Code         uint64   `json:"code"`
	Version      string   `json:"version"`
	Format       string   `json:"format"`
	SHA256       string   `json:"sha256"`
	Size         int64    `json:"size"`
	Notes        string   `json:"notes"`
	Licence      string   `json:"licence"`
	Vendor       string   `json:"vendor"`
	Capabilities []string `json:"caps"`
	SystemCaps   []string `json:"approved_system_caps"`
	ABI          string   `json:"abi"`
	Devices      []string `json:"devices"`
	Download     string   `json:"download"`
	Approval     Approval `json:"approval"`
	// NS18: "stable" or "dev", and the neoui protocol the package needs ("" = any).
	Channel  string `json:"channel"`
	Protocol string `json:"protocol,omitempty"`
	// NS24: a classic release's grade from its Pixel run.
	Compat *Compat `json:"compat,omitempty"`
	// The release's source (a URL for builds) and whether the store checked it (NS19); the website shows them.
	Source         string `json:"-"`
	SourceVerified bool   `json:"-"`
}

type Approval struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

type ApprovalRecord struct {
	ID                 int64    `json:"release_id"`
	AppID              string   `json:"app_id"`
	UID                uint32   `json:"uid"`
	Vendor             string   `json:"vendor"`
	Version            string   `json:"version"`
	Code               uint64   `json:"code"`
	Format             string   `json:"format"`
	ABI                string   `json:"abi"`
	SHA256             string   `json:"sha256"`
	Size               int64    `json:"size"`
	ApprovedSystemCaps []string `json:"approved_system_caps"`
}

func SignApproval(key ed25519.PrivateKey, record ApprovalRecord) (Approval, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Approval{}, errors.New("a valid Store signing key is required for release approval")
	}
	if record.ApprovedSystemCaps == nil {
		record.ApprovedSystemCaps = []string{}
	}
	payload, err := json.Marshal(record)
	if err != nil {
		return Approval{}, err
	}
	return Approval{Payload: payload, Signature: ed25519.Sign(key, append([]byte(ApprovalDomain), payload...))}, nil
}

type PackageDownload struct {
	AppID   string
	Version string
	Format  string
	SHA256  string
	Size    int64
}

// ParseProtocol reads a neoui protocol version, "MAJOR.MINOR" ("" = none).
func ParseProtocol(text string) ([]int32, error) {
	if text == "" {
		return nil, nil
	}
	major, minor, ok := strings.Cut(text, ".")
	a, err1 := strconv.ParseUint(major, 10, 16)
	b, err2 := strconv.ParseUint(minor, 10, 16)
	if !ok || err1 != nil || err2 != nil {
		return nil, fmt.Errorf("protocol %q must be MAJOR.MINOR", text)
	}
	return []int32{int32(a), int32(b)}, nil
}
