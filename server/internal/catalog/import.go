// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/NeoSymbian/store/server/internal/sis"
)

const (
	maxManifestBytes     = 4 << 20
	maxLicenceProofBytes = 1 << 20
)

var slugPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
var localePattern = regexp.MustCompile(`^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$`)

type ImportRepository interface {
	Import(context.Context, Manifest, map[string]Media) error
}

type releaseRepository interface {
	ImportReleases(context.Context, Manifest, map[string]Media, map[string]PreparedRelease, ed25519.PrivateKey) error
}

type ImageStore interface {
	EnsureBucket(context.Context) error
	Put(context.Context, Media, io.Reader) error
}

// Import publishes a metadata-only catalogue.
func Import(ctx context.Context, repo ImportRepository, images ImageStore, manifestPath string) error {
	return ImportWithKey(ctx, repo, images, manifestPath, nil)
}

// ImportWithKey stages media and any approved packages before publishing the
// catalogue in one database transaction. Metadata-only imports need no key.
func ImportWithKey(ctx context.Context, repo ImportRepository, images ImageStore, manifestPath string, key ed25519.PrivateKey) error {
	root, err := os.OpenRoot(filepath.Dir(manifestPath))
	if err != nil {
		return err
	}
	defer root.Close()
	data, err := readLocalFile(root, filepath.Base(manifestPath), maxManifestBytes)
	if err != nil {
		return err
	}

	var manifest Manifest
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return fmt.Errorf("decode catalogue: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return errors.New("catalogue must contain a single JSON object")
	}
	if err := manifest.validate(); err != nil {
		return err
	}

	var publisher releaseRepository
	if manifest.hasReleases() {
		if len(key) != ed25519.PrivateKeySize {
			return errors.New("an Ed25519 signing key is required to import releases")
		}
		var ok bool
		publisher, ok = repo.(releaseRepository)
		if !ok {
			return errors.New("catalogue repository does not support releases")
		}
	}

	paths := manifest.imagePaths()
	media := make(map[string]Media, len(paths))
	if len(paths) > 0 || publisher != nil {
		if err := images.EnsureBucket(ctx); err != nil {
			return fmt.Errorf("prepare object bucket: %w", err)
		}
	}
	for _, path := range paths {
		data, err := readLocalFile(root, path, MaxImageBytes)
		if err != nil {
			return err
		}
		item, err := inspectImage(data)
		if err != nil {
			return fmt.Errorf("image %q: %w", path, err)
		}
		if err := images.Put(ctx, item, bytes.NewReader(data)); err != nil {
			return fmt.Errorf("store image %q: %w", path, err)
		}
		media[path] = item
	}

	if publisher == nil {
		if err := repo.Import(ctx, manifest, media); err != nil {
			return fmt.Errorf("publish catalogue: %w", err)
		}
		return nil
	}

	releases := make(map[string]PreparedRelease)
	for _, app := range manifest.Apps {
		if app.Release == nil {
			continue
		}
		release, err := stageRelease(ctx, root, images, *app.Release)
		if err != nil {
			return fmt.Errorf("app %q release: %w", app.ID, err)
		}
		releases[app.ID] = release
	}
	if err := publisher.ImportReleases(ctx, manifest, media, releases, key); err != nil {
		return fmt.Errorf("publish catalogue: %w", err)
	}
	return nil
}

func (m Manifest) hasReleases() bool {
	for _, app := range m.Apps {
		if app.Release != nil {
			return true
		}
	}
	return false
}

func stageRelease(ctx context.Context, root *os.Root, storage ImageStore, input ReleaseInput) (PreparedRelease, error) {
	proof, err := readLocalFile(root, input.LicenceProof, maxLicenceProofBytes)
	if err != nil {
		return PreparedRelease{}, fmt.Errorf("read licence proof: %w", err)
	}
	if len(bytes.TrimSpace(proof)) == 0 {
		return PreparedRelease{}, errors.New("licence proof file is empty")
	}

	source, err := root.Open(input.Package)
	if err != nil {
		return PreparedRelease{}, err
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil {
		return PreparedRelease{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > sis.MaxPackage {
		return PreparedRelease{}, fmt.Errorf("package must be a regular file of at most %d bytes", sis.MaxPackage)
	}
	var prepared PreparedRelease
	err = WithPreparedPackage(source, input.Package, func(release PreparedRelease, reader io.Reader) error {
		prepared = release
		if err := storage.Put(ctx, release.Media(), reader); err != nil {
			return fmt.Errorf("store package: %w", err)
		}
		return nil
	})
	if err != nil {
		return PreparedRelease{}, err
	}
	prepared.Input = input
	prepared.Proof = proof
	prepared.Channel = input.Channel
	prepared.ApprovedSystemCaps = input.ApprovedSystemCaps
	return prepared, nil
}

// WithPreparedPackage validates and hashes the original bounded stream of a
// .sis, .sisx or .npk. The callback consumes the original bytes before the
// temporary file is removed.
func WithPreparedPackage(source io.Reader, filename string, consume func(PreparedRelease, io.Reader) error) error {
	format := strings.ToLower(filepath.Ext(filename))
	if format != ".sis" && format != ".sisx" && format != ".npk" {
		return errors.New("release package must have a .sis, .sisx or .npk extension")
	}
	staged, err := os.CreateTemp("", "neostore-pkg-*")
	if err != nil {
		return fmt.Errorf("stage package: %w", err)
	}
	defer os.Remove(staged.Name())
	defer staged.Close()
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(staged, hash), io.LimitReader(source, sis.MaxPackage+1))
	if err != nil {
		return fmt.Errorf("read package: %w", err)
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	if format == ".npk" {
		release, err := prepareNPK(staged, size, digest)
		if err != nil {
			return err
		}
		return consume(release, io.NewSectionReader(staged, 0, size))
	}
	pkg, err := sis.Read(staged, size)
	if err != nil {
		return err
	}
	if pkg.InstallType != "SA" {
		return fmt.Errorf("unsupported SIS install type %s: a full application package is required", pkg.InstallType)
	}
	metadata, err := json.Marshal(pkg)
	if err != nil {
		return err
	}
	return consume(PreparedRelease{
		Format:       format[1:],
		SHA256:       digest,
		Size:         size,
		UID:          pkg.UID,
		Version:      pkg.Version,
		Vendor:       pkg.Vendor,
		Metadata:     metadata,
		Capabilities: pkg.RequestedCapabilities,
		ABI:          DefaultABI,
		Devices:      []string{},
	}, io.NewSectionReader(staged, 0, size))
}

// InspectArtwork checks a bounded PNG or JPEG and returns its original digest.
func InspectArtwork(data []byte) (Media, error) {
	if len(data) > MaxImageBytes {
		return Media{}, errors.New("artwork exceeds the size limit")
	}
	return inspectImage(data)
}

// ValidateListing applies the existing import rules to a console candidate.
func ValidateListing(listing Listing) error { return listing.validate() }

func readLocalFile(root *os.Root, path string, limit int64) ([]byte, error) {
	file, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%q must be a regular file of at most %d bytes", path, limit)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%q exceeds %d bytes", path, limit)
	}
	return data, nil
}

func inspectImage(data []byte) (Media, error) {
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return Media{}, err
	}
	if config.Width < 1 || config.Height < 1 || config.Width > MaxImageWidth ||
		config.Height > MaxImageWidth || config.Width*config.Height > MaxImagePixels {
		return Media{}, errors.New("unsupported image dimensions")
	}
	if _, _, err := image.Decode(bytes.NewReader(data)); err != nil {
		return Media{}, err
	}
	digest := sha256.Sum256(data)
	return Media{
		SHA256: hex.EncodeToString(digest[:]),
		MIME:   "image/" + format,
		Size:   int64(len(data)),
		Width:  config.Width,
		Height: config.Height,
	}, nil
}

func (m Manifest) imagePaths() []string {
	var paths []string
	seen := make(map[string]bool)
	add := func(path string) {
		if path != "" && !seen[path] {
			paths = append(paths, path)
			seen[path] = true
		}
	}
	for _, app := range m.Apps {
		add(app.Icon)
		add(app.Banner)
		for _, path := range app.Screenshots {
			add(path)
		}
	}
	for _, banner := range m.Banners {
		add(banner.Image)
	}
	return paths
}

func (m *Manifest) validate() error {
	if m.Version != 1 {
		return fmt.Errorf("unsupported catalogue format version %d", m.Version)
	}
	seen := make(map[string]bool)
	for _, developer := range m.Developers {
		if err := checkID(seen, "developer", developer.ID); err != nil {
			return err
		}
		if strings.TrimSpace(developer.Name) == "" {
			return fmt.Errorf("developer %q needs a name", developer.ID)
		}
	}
	for _, category := range m.Categories {
		if err := checkID(seen, "category", category.Slug); err != nil {
			return err
		}
		if strings.TrimSpace(category.Name) == "" || !validKind(category.Kind) {
			return fmt.Errorf("category %q needs a name and an app or game kind", category.Slug)
		}
	}
	for i := range m.Apps {
		app := &m.Apps[i]
		if err := checkID(seen, "app", app.ID); err != nil {
			return err
		}
		if err := app.validate(); err != nil {
			return fmt.Errorf("app %q: %w", app.ID, err)
		}
	}
	for _, collection := range m.Collections {
		if err := checkID(seen, "collection", collection.Slug); err != nil {
			return err
		}
		if strings.TrimSpace(collection.Name) == "" {
			return fmt.Errorf("collection %q needs a name", collection.Slug)
		}
		members := make(map[string]bool)
		for _, id := range collection.Apps {
			if err := checkID(members, "collection member", id); err != nil {
				return fmt.Errorf("collection %q: %w", collection.Slug, err)
			}
		}
	}
	for _, banner := range m.Banners {
		if err := checkID(seen, "banner", banner.Slug); err != nil {
			return err
		}
		if strings.TrimSpace(banner.Title) == "" || !validSlug(banner.AppID) {
			return fmt.Errorf("banner %q needs a title and an app ID", banner.Slug)
		}
	}
	for _, path := range m.imagePaths() {
		if !validLocalPath(path) {
			return fmt.Errorf("invalid relative image path %q", path)
		}
	}
	return nil
}

func (app *Listing) validate() error {
	if !validSlug(app.DeveloperID) || !validSlug(app.Category) {
		return errors.New("developer_id and category must be slugs")
	}
	if (app.Platform != "neo" && app.Platform != "s60") || !validKind(app.Kind) {
		return errors.New("platform must be neo or s60 and kind must be app or game")
	}
	if app.Status == "" {
		app.Status = "listed"
	}
	if app.Status != "listed" && app.Status != "draft" {
		return errors.New("status must be listed or draft")
	}
	if app.SourceURL != "" {
		source, err := url.Parse(app.SourceURL)
		if err != nil || (source.Scheme != "https" && source.Scheme != "http") || source.Hostname() == "" || source.User != nil {
			return errors.New("source_url must be an HTTP(S) URL without credentials")
		}
	}
	if len(app.Texts) == 0 {
		return errors.New("at least one locale is required")
	}
	for lang, text := range app.Texts {
		if !localePattern.MatchString(lang) || strings.TrimSpace(text.Name) == "" ||
			utf8.RuneCountInString(text.Name) > 30 || utf8.RuneCountInString(text.Summary) > 80 {
			return fmt.Errorf("invalid listing text for locale %q (name 1–30, summary up to 80 characters)", lang)
		}
	}
	if len(app.Screenshots) > 8 {
		return errors.New("at most eight screenshots are supported")
	}
	for _, path := range app.Screenshots {
		if path == "" {
			return errors.New("screenshot paths must be nonempty")
		}
	}
	if app.Release != nil {
		npkRelease := strings.EqualFold(filepath.Ext(app.Release.Package), ".npk")
		if npkRelease != (app.Platform == "neo") {
			return errors.New("an s60 listing takes a .sis or .sisx release and a neo listing an .npk")
		}
		if err := validateRelease(*app.Release); err != nil {
			return err
		}
	}
	return nil
}

func validateRelease(input ReleaseInput) error {
	if !validLocalPath(input.Package) {
		return errors.New("release package must be a relative path")
	}
	extension := strings.ToLower(filepath.Ext(input.Package))
	if extension != ".sis" && extension != ".sisx" && extension != ".npk" {
		return errors.New("release package must have a .sis, .sisx or .npk extension")
	}
	if !validLocalPath(input.LicenceProof) {
		return errors.New("release licence_proof must be a relative path")
	}
	if input.Channel != "" && input.Channel != ChannelStable && input.Channel != ChannelDev {
		return errors.New("release channel must be stable or dev")
	}
	if input.Compat != nil {
		if err := input.Compat.Validate(); err != nil {
			return err
		}
		if input.Channel != ChannelDev && !StableGrade(input.Compat.Grade) {
			return errors.New("a release graded below B goes to the dev channel (NS24)")
		}
	}
	for _, field := range []struct{ name, value string }{
		{"source", input.Source}, {"licence", input.Licence}, {"approved_by", input.ApprovedBy},
	} {
		if strings.TrimSpace(field.value) == "" || strings.ContainsRune(field.value, 0) {
			return fmt.Errorf("release %s is required", field.name)
		}
	}
	return nil
}

func validLocalPath(path string) bool {
	return filepath.IsLocal(path) && filepath.Clean(path) == path && path != "."
}

func checkID(seen map[string]bool, kind, id string) error {
	if !validSlug(id) {
		return fmt.Errorf("invalid %s ID %q", kind, id)
	}
	key := kind + "/" + id
	if seen[key] {
		return fmt.Errorf("duplicate %s ID %q", kind, id)
	}
	seen[key] = true
	return nil
}

func validSlug(s string) bool {
	return len(s) <= 64 && slugPattern.MatchString(s)
}

func validKind(kind string) bool {
	return kind == "app" || kind == "game"
}
