// SPDX-License-Identifier: Apache-2.0

package web

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/NeoSymbian/store/server/internal/auth"
	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/NeoSymbian/store/server/internal/db"
	"github.com/NeoSymbian/store/server/internal/sis"
)

const (
	proofLimit     = 1 << 20
	noticeLimit    = 256 << 10
	uploadOverhead = 64 << 10
)

func (s *Site) uploadMedia(w http.ResponseWriter, r *http.Request) {
	id, err := submissionID(r)
	if err != nil {
		uploadError(w, err)
		return
	}
	multipartUpload(w, r, catalog.MaxImageBytes+uploadOverhead, func(parts *multipart.Reader) error {
		file, err := parts.NextPart()
		if err != nil {
			return malformedUpload(err)
		}
		if file.FormName() != "file" || file.FileName() == "" {
			return fmt.Errorf("%w: choose an image file", db.ErrReviewInvalid)
		}
		return s.workflow.UploadMedia(r.Context(), auth.Current(r).ID, id, r.PathValue("slot"), http.MaxBytesReader(w, file, catalog.MaxImageBytes))
	})
}

func (s *Site) uploadRelease(w http.ResponseWriter, r *http.Request) {
	id, err := submissionID(r)
	if err != nil {
		uploadError(w, err)
		return
	}
	multipartUpload(w, r, sis.MaxPackage+proofLimit+noticeLimit+uploadOverhead, func(parts *multipart.Reader) error {
		input, file, err := releaseParts(parts)
		if err != nil {
			return err
		}
		return s.workflow.UploadPackage(r.Context(), auth.Current(r).ID, id, file.FileName(), http.MaxBytesReader(w, file, sis.MaxPackage), input)
	})
}

func multipartUpload(w http.ResponseWriter, r *http.Request, limit int64, receive func(*multipart.Reader) error) {
	controller := http.NewResponseController(w)
	deadline := time.Now().Add(3 * time.Minute)
	if err := controller.SetReadDeadline(deadline); err != nil && !errors.Is(err, http.ErrNotSupported) {
		uploadError(w, err)
		return
	}
	if err := controller.SetWriteDeadline(deadline.Add(30 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		uploadError(w, err)
		return
	}
	if r.ContentLength > limit {
		uploadError(w, &http.MaxBytesError{Limit: limit})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	parts, err := r.MultipartReader()
	if err != nil {
		uploadError(w, malformedUpload(err))
		return
	}
	if err := receive(parts); err != nil {
		uploadError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func releaseParts(parts *multipart.Reader) (db.SISInput, *multipart.Part, error) {
	var input db.SISInput
	limits := map[string]int64{"source": 2048, "licence": 256, "notes": noticeLimit, "proof": proofLimit}
	for range len(limits) + 1 {
		part, err := parts.NextPart()
		if err != nil {
			return input, nil, malformedUpload(err)
		}
		name := part.FormName()
		if name == "file" && part.FileName() != "" && len(limits) == 0 {
			return input, part, nil
		}
		limit, acceptable := limits[name]
		if !acceptable || (name != "proof" && part.FileName() != "") {
			return input, nil, fmt.Errorf("%w: release fields must precede the package file", db.ErrReviewInvalid)
		}
		value, err := io.ReadAll(io.LimitReader(part, limit+1))
		if err != nil {
			return input, nil, malformedUpload(err)
		}
		if int64(len(value)) > limit {
			return input, nil, &http.MaxBytesError{Limit: limit}
		}
		if !utf8.Valid(value) {
			return input, nil, fmt.Errorf("%w: release fields and proof must be UTF-8 text", db.ErrReviewInvalid)
		}
		delete(limits, name)
		switch name {
		case "source":
			input.Source = string(value)
		case "licence":
			input.Licence = string(value)
		case "notes":
			input.Notes = string(value)
		case "proof":
			input.Proof = value
		}
	}
	return input, nil, fmt.Errorf("%w: choose a .sis, .sisx or .npk package", db.ErrReviewInvalid)
}

func malformedUpload(err error) error {
	var oversized *http.MaxBytesError
	if errors.As(err, &oversized) {
		return err
	}
	return fmt.Errorf("%w: could not read the upload", db.ErrReviewInvalid)
}

func uploadError(w http.ResponseWriter, err error) {
	status := reviewStatus(err)
	if status == http.StatusInternalServerError {
		slog.Error("Store upload failed", "error", err)
	}
	http.Error(w, reviewMessage(err), status)
}
