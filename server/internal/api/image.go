// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"image"
	"image/color"
	_ "image/jpeg" // register JPEG input
	"image/png"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"golang.org/x/image/draw"
)

func (s *server) image(w http.ResponseWriter, r *http.Request) {
	digest := r.PathValue("sha256")
	if !validDigest(digest) {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	width, format, err := imageOptions(r.URL.RawQuery)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	record, err := s.repo.PublishedMedia(r.Context(), digest)
	if err != nil {
		writeFailure(w, err)
		return
	}
	if record.SHA256 != digest || record.Size < 1 || record.Size > catalog.MaxImageBytes ||
		!validImageSize(record.Width, record.Height) {
		writeFailure(w, errors.New("invalid catalogue image metadata"))
		return
	}

	if width == 0 {
		width = record.Width
	}
	scaledHeight := max(1, (int64(record.Height)*int64(width)+int64(record.Width/2))/int64(record.Width))
	if scaledHeight > catalog.MaxImagePixels/int64(width) {
		writeError(w, http.StatusBadRequest, "requested image dimensions exceed the size limit")
		return
	}
	height := int(scaledHeight)

	original, err := s.blobs.Get(r.Context(), digest)
	if err != nil {
		writeFailure(w, err)
		return
	}
	defer original.Close()

	data, err := io.ReadAll(io.LimitReader(original, record.Size+1))
	if err != nil {
		writeFailure(w, err)
		return
	}
	actual := sha256.Sum256(data)
	if int64(len(data)) != record.Size || hex.EncodeToString(actual[:]) != digest {
		writeFailure(w, errors.New("catalogue image does not match its recorded digest or size"))
		return
	}
	config, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || config.Width != record.Width || config.Height != record.Height {
		writeFailure(w, errors.New("catalogue image does not match its recorded dimensions"))
		return
	}
	source, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		writeFailure(w, err)
		return
	}

	if width != record.Width || height != record.Height {
		resized := image.NewNRGBA(image.Rect(0, 0, width, height))
		draw.ApproxBiLinear.Scale(resized, resized.Bounds(), source, source.Bounds(), draw.Src, nil)
		source = resized
	}

	contentType := "application/octet-stream"
	var body []byte
	if format == "png" {
		var encoded bytes.Buffer
		if err := png.Encode(&encoded, source); err != nil {
			writeFailure(w, err)
			return
		}
		contentType, body = "image/png", encoded.Bytes()
	} else {
		body = argb(source)
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Neo-Width", strconv.Itoa(width))
	w.Header().Set("X-Neo-Height", strconv.Itoa(height))
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

func validDigest(value string) bool {
	if len(value) != sha256.Size*2 || strings.ToLower(value) != value {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validImageSize(width, height int) bool {
	return width > 0 && width <= catalog.MaxImageWidth && height > 0 &&
		height <= catalog.MaxImagePixels/width
}

func imageOptions(query string) (int, string, error) {
	values, err := url.ParseQuery(query)
	if err != nil || len(values["w"]) > 1 || len(values["fmt"]) > 1 {
		return 0, "", errors.New("invalid image query")
	}
	format := values.Get("fmt")
	if format == "" {
		format = "png"
	}
	if format != "png" && format != "argb" {
		return 0, "", errors.New("fmt must be png or argb")
	}
	value := values.Get("w")
	if value == "" {
		return 0, format, nil
	}
	width, err := strconv.Atoi(value)
	if err != nil || width < 1 || width > catalog.MaxImageWidth {
		return 0, "", errors.New("invalid image width")
	}
	return width, format, nil
}

func argb(source image.Image) []byte {
	bounds := source.Bounds()
	body := make([]byte, bounds.Dx()*bounds.Dy()*4)
	offset := 0
	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			pixel := color.NRGBAModel.Convert(source.At(x, y)).(color.NRGBA)
			body[offset] = pixel.A
			body[offset+1] = pixel.R
			body[offset+2] = pixel.G
			body[offset+3] = pixel.B
			offset += 4
		}
	}
	return body
}
