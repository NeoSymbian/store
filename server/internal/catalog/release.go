// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
)

const ApprovalDomain = "neostore-sis-approval-v1\x00"
const PackageMIME = "application/vnd.symbian.install"

type ReleaseInput struct {
	Package      string `json:"package"`
	Source       string `json:"source"`
	Licence      string `json:"licence"`
	LicenceProof string `json:"licence_proof"`
	ApprovedBy   string `json:"approved_by"`
	Notes        string `json:"notes"`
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
}

func (r PreparedRelease) Media() Media {
	return Media{SHA256: r.SHA256, Size: r.Size, MIME: PackageMIME}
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
	Download     string   `json:"download"`
	Approval     Approval `json:"approval"`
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
