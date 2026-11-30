# Store catalogue server

The local server publishes metadata and optional artwork for NeoSymbian and
classic S60 listings. The three included listings are fictional. The operator
CLI can publish classic SIS v2 releases, and the API serves their signed
approval records and downloads. Developer uploads, update checks, ratings
and GitHub sign-in belong to later phases.

## Run locally

Run these commands from this directory with Docker Compose. The pinned MinIO
source build can take several minutes on the first run.

Docker Compose groups the Store API, PostgreSQL, Redis and MinIO under
`neosymbian`. Each service carries `org.neosymbian.stack=neosymbian`.
Their loopback ports are `8080`, `55432`, `56379`, and `59000`,
respectively. Set `STORE_API_PORT` to use a different API host port.

```sh
docker compose up -d --build --wait
docker compose exec -T store-api neostore admin import --file /app/fixtures/catalogue.json
curl -i http://127.0.0.1:8080/v1/index
```

The API applies database migrations at startup and keeps its Ed25519 signing
key in a named volume. Read the public key with
`docker compose exec -T store-api cat /var/lib/neostore/store.pub`.
Importing the optional fixtures is an explicit command. The running API
retains catalogue data and its signing key across normal restarts.
`docker compose down` stops the stack and retains its volumes.

### Run Go on the host

For host-side development with Go 1.27.3, start only the backing services and
run the server locally.

```sh
docker compose up -d --build --wait postgres minio redis
export STORE_DATABASE_URL='postgres://neo_store:neo_store@127.0.0.1:55432/neo_store?sslmode=disable'
export STORE_S3_ENDPOINT=127.0.0.1:59000
export STORE_S3_ACCESS_KEY=neo-store-dev
export STORE_S3_SECRET_KEY=neo-store-dev-secret
export STORE_S3_BUCKET=neostore
export STORE_SIGNING_KEY_FILE=./local-signing.key
go build ./cmd/neostore
./neostore admin keygen --out "$STORE_SIGNING_KEY_FILE"
./neostore migrate
./neostore admin import --file fixtures/catalogue.json
./neostore serve
```

Run `admin keygen` once and reuse the private key across restarts. The CLI
prints the public key and writes the private seed with mode `0600`.
The bucket is created on the first media import. Use `STORE_LISTEN`
to change the host process's default `127.0.0.1:8080`. For Atlas development,
point `STORE_DATABASE_URL` to the database reached through the Atlas dev tunnel
and keep the local MinIO service. Set `STORE_S3_TLS=true` for a TLS-enabled
object-store endpoint.

## Import listings

Use [the example manifest](fixtures/catalogue.json) as a template. Listing IDs
are stable slugs independent of future installable packages. A listing defaults
to `listed`. Use `draft` to store metadata before it is publicly readable. The
index uses English text when available and the first locale in sort order
otherwise. Provide the complete list of translations and screenshots for each
listing in an import. Other listings are kept.

Optional `icon`, `banner`, `screenshots` and featured banner `image` values
are paths to PNG or JPEG files relative to the JSON file. Screenshots and
featured entries follow their manifest order. A supplied `collections` or
`banners` array replaces that featured section. An empty array clears it and
an omitted section keeps its previous contents. A failed import leaves the
published catalogue at its previous state. Successfully uploaded blobs from a
failed import remain private.

### Publish an approved classic release

Add a `release` object to a listed `s60` app in the manifest.

```json
{
  "package": "release.sis",
  "source": "Source repository and revision for this exact binary",
  "licence": "LicenseRef-Author-Permission",
  "licence_proof": "permission.txt",
  "approved_by": "Store release operator",
  "notes": "Initial release."
}
```

Keep the original package and the permission record beside the manifest in
a private directory. Use `neostore admin import --file catalogue.json` with
the same `STORE_SIGNING_KEY_FILE` used by the serving instance. The UID,
vendor, version and requested capabilities come from the SIS controller.
The private permission record must cover the exact binary and its bundled
components. Identical releases are idempotent. A new release advances the
numeric version and keeps the same listing, owner, UID and vendor.

## Read API

| Request | Response |
| --- | --- |
| `GET /v1/index` | JSON array of listing summaries in ID order. |
| `GET /v1/apps/{id}` | Summary and detail, including `developer`, `texts` keyed by locale, `licence`, `source_url`, `banner` and ordered `screenshots`. |
| `GET /v1/featured` | Object with ordered `banners` and `collections`, including summaries in each collection. |
| `GET /v1/categories` | JSON array of categories in slug order. |
| `GET /v1/search?q=…` | Up to 50 listing summaries ranked by full-text relevance, breaking ties by ID. |
| `GET /img/{sha256}?w=192&fmt=png` | A resized image from a published listing or banner. |
| `GET /dl/{sha256}`, `HEAD /dl/{sha256}` | Original bytes of an approved package on a listed app. Supports single byte ranges and a strong SHA-256 ETag. |

The summary includes `id`, `name`, `summary`, `kind`, `platform`,
`category` and `icon`. `uid`, `version`, `code`, `size` and package
`sha256` identify the latest approved release, or are null for metadata-only
listings. Detail lists approved releases newest first. Each release has a
`download` path and an `approval` object. Decode its `payload` and
`signature` using standard padded base64 and verify Ed25519 over
`neostore-sis-approval-v1` + one NUL byte + the exact decoded payload.
After checking the signature, compare the signed UID and digest against the
package. Legacy signer information is not a grant of system capabilities.

Verify the index's `X-Neo-Sig` using the store public key. Decode the header as
standard padded base64 and verify the Ed25519 signature against the exact JSON
response bytes after HTTP gzip decompression, before parsing. Keep the same
bytes for offline use. The weak ETag identifies those bytes and is shared by
gzip and uncompressed responses. Send it in `If-None-Match` to revalidate.

Image references contain the lowercase SHA-256 of the original media. Icons
and banners give the digest directly. Screenshot entries also carry dimensions,
MIME type and size. Omit `w` to use the source width, or specify an output width
from 1 to 4096 subject to the pixel limit. `fmt` defaults to `png`. Use
`fmt=argb` for row-major, straight-alpha A, R, G, B bytes. Read
`X-Neo-Width` and `X-Neo-Height` to get the output dimensions.

## Checks

```sh
gofmt -l .
go vet ./...
go build ./cmd/neostore
go test ./...
```

Testcontainers starts disposable PostgreSQL 17 and MinIO instances. Use
`go test -short ./...` for checks that can run without Docker.
If you already built the pinned MinIO image with Compose, run
`STORE_TEST_MINIO_IMAGE=neosymbian-store-minio go test ./...` to reuse it in a
fresh test container.
