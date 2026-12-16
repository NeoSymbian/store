// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"errors"
	"fmt"
)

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
	// Appended in ST8/NS15; older clients ignore them.
	ABI         *string `json:"abi"`
	Format      *string `json:"format"`
	RatingCount int64   `json:"rating_count"`
	// NS18: the channel of the release above ("dev" only in a Dev phone's index).
	Channel *string `json:"channel"`
	// NS24: the grade of a classic release above (nil = not graded).
	Grade *string `json:"grade"`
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
	TopReviews      []Review        `json:"top_reviews"`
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

// Review is one visible rating. Device is the first four hex digits of the device key (NS03: "Device 9C41").
type Review struct {
	Device  string `json:"device"`
	Key     string `json:"key"`
	Stars   int    `json:"stars"`
	Text    string `json:"text"`
	Version string `json:"version"`
	Updated string `json:"updated"`
}

// ReviewPage is one page of reviews; Next is the opaque cursor for the following page, empty at the end.
type ReviewPage struct {
	Reviews []Review `json:"reviews"`
	Next    string   `json:"next"`
}

// Rating is a device's signed rating as posted (ST8).
type Rating struct {
	AppID   string
	Stars   int
	Text    string
	Version string
	TS      int64
	PubKey  []byte
	Sig     []byte
}

// Installed is one (uid, code) pair a phone reports to /v1/updates.
type Installed struct {
	UID  uint32 `json:"uid"`
	Code uint64 `json:"code"`
}

// Update is a newer approved release for an installed package.
type Update struct {
	AppID string `json:"id"`
	Release
}

// Report is an open report on a review, for the admin queue.
type Report struct {
	AppID   string
	Key     string
	Stars   int
	Text    string
	Hidden  bool
	Reports int
	Reasons []string
}

// ErrStale refuses a rating that is not newer than the device's stored one (a replay).
var ErrStale = errors.New("this device already posted an equal or newer rating")

// RatingDomain and ReportDomain prefix the device-signed messages (ST8, store.md "Ratings").
const (
	RatingDomain = "neostore-rating-v1\x00"
	ReportDomain = "neostore-report-v1\x00"
)

// RatingMessage is what a device signs for a rating: RatingDomain, then app id, stars, version, ts and text, each
// followed by a NUL except the text. The text may hold anything but NUL.
func RatingMessage(r Rating) []byte {
	return fmt.Appendf([]byte(RatingDomain), "%s\x00%d\x00%s\x00%d\x00%s", r.AppID, r.Stars, r.Version, r.TS, r.Text)
}

// ReportMessage is what a device signs to report a review: ReportDomain, app id, the reviewed key in hex, ts, reason.
func ReportMessage(appID, reviewedKey string, ts int64, reason string) []byte {
	return fmt.Appendf([]byte(ReportDomain), "%s\x00%s\x00%d\x00%s", appID, reviewedKey, ts, reason)
}

// ErrBadCursor refuses a reviews cursor or sort the server did not make.
var ErrBadCursor = errors.New("invalid reviews cursor or sort")

// AppReportDomain prefixes what a device signs to report an app (NS23).
const AppReportDomain = "neostore-app-report-v1\x00"

// AppReportMessage is what a device signs to report an app: AppReportDomain, app id, kind, email, ts, text.
func AppReportMessage(appID, kind, email string, ts int64, text string) []byte {
	return fmt.Appendf([]byte(AppReportDomain), "%s\x00%s\x00%s\x00%d\x00%s", appID, kind, email, ts, text)
}
