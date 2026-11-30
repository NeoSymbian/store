// SPDX-License-Identifier: Apache-2.0

package catalog

import "errors"

var ErrNotFound = errors.New("catalogue entry not found")

const (
	MaxImageBytes  = 16 << 20
	MaxImagePixels = 16 << 20
	MaxImageWidth  = 4096
)

type Manifest struct {
	Version     int          `json:"version"`
	Developers  []Developer  `json:"developers"`
	Categories  []Category   `json:"categories"`
	Apps        []Listing    `json:"apps"`
	Collections []Collection `json:"collections"`
	Banners     []Banner     `json:"banners"`
}

type Developer struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Category struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type Text struct {
	Name        string `json:"name"`
	Caption     string `json:"caption"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
}

type Listing struct {
	ID          string          `json:"id"`
	DeveloperID string          `json:"developer_id"`
	Platform    string          `json:"platform"`
	Kind        string          `json:"kind"`
	Category    string          `json:"category"`
	Licence     string          `json:"licence"`
	SourceURL   string          `json:"source_url"`
	Status      string          `json:"status"`
	Icon        string          `json:"icon"`
	Banner      string          `json:"banner"`
	Screenshots []string        `json:"screenshots"`
	Texts       map[string]Text `json:"texts"`
	Release     *ReleaseInput   `json:"release,omitempty"`
}

type Collection struct {
	Slug string   `json:"slug"`
	Name string   `json:"name"`
	Apps []string `json:"apps"`
}

type Banner struct {
	Slug  string `json:"slug"`
	Title string `json:"title"`
	AppID string `json:"app_id"`
	Image string `json:"image"`
}

// Media identifies the original bytes. Resized versions use the same hash and
// are selected by the image endpoint's query parameters.
type Media struct {
	SHA256 string `json:"sha256"`
	MIME   string `json:"mime"`
	Size   int64  `json:"size"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

type Summary struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Summary  string   `json:"summary"`
	Kind     string   `json:"kind"`
	Platform string   `json:"platform"`
	Category string   `json:"category"`
	Icon     *string  `json:"icon"`
	Key      *string  `json:"key"`
	UID      *uint32  `json:"uid"`
	Rating   *float64 `json:"rating"`
	Version  *string  `json:"version"`
	Code     *uint64  `json:"code"`
	Size     *int64   `json:"size"`
	SHA256   *string  `json:"sha256"`
}

type Detail struct {
	Summary
	Developer       Developer       `json:"developer"`
	Texts           map[string]Text `json:"texts"`
	Licence         string          `json:"licence"`
	SourceURL       string          `json:"source_url"`
	Banner          *string         `json:"banner"`
	Screenshots     []Media         `json:"screenshots"`
	Releases        []Release       `json:"releases"`
	Capabilities    []string        `json:"caps"`
	RatingHistogram []int           `json:"rating_histogram"`
	TopReviews      []struct{}      `json:"top_reviews"`
}

type Featured struct {
	Banners     []Banner             `json:"banners"`
	Collections []FeaturedCollection `json:"collections"`
}

type FeaturedCollection struct {
	Slug string    `json:"slug"`
	Name string    `json:"name"`
	Apps []Summary `json:"apps"`
}
