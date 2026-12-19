# Store catalogue server

The server publishes metadata and optional artwork for NeoSymbian and classic
S60 listings. The three local fixtures are fictional. The operator CLI can
publish classic SIS v2 releases, and the public API serves their signed
approval records and downloads. The optional web routes provide the public
catalogue and the GitHub-authenticated publishing console. Developers publish
signed NeoSymbian `.npk` packages from the console with registered keys and
store-assigned UIDs. Phones check for updates and post signed ratings.

## Atlas production

The `prod-nsstore-api` deployment in the `prod-nsstore` namespace uses the
existing `prod-infra` PostgreSQL and MinIO services, with the `nsstore`
database and a private bucket. Local Compose supplies Redis for development.
The production API has no Redis dependency.

The Cloudflare tunnel points `store.neosymbian.org` at `127.0.0.1:8195` on
Atlas. `/v1/` and `/dl/` support both HTTP and HTTPS. Use HTTPS for `/img/`.
The initial rollout was deployed directly to k3s. GitHub Actions runs the
build and Testcontainers checks. [ST1 CI run](https://github.com/NeoSymbian/store/actions/runs/46437480834)

From an operator checkout with Atlas SSH access:

```sh
ssh -o BatchMode=yes atlas 'kubectl -n prod-nsstore get deploy prod-nsstore-api'
ssh -o BatchMode=yes atlas 'kubectl -n prod-nsstore exec deploy/prod-nsstore-api -c api -- cat /signing/store.pub'
curl --fail --silent --show-error https://store.neosymbian.org/v1/index
```

### Enable the ST2 web surfaces

Use the same Atlas database, private MinIO bucket and Store signing key. Run
the additive migrations with the new image before the API starts. The phone
API remains available when the web features are disabled.

| Setting | Purpose |
| --- | --- |
| `STORE_WEB_ENABLED=true` | Public catalogue at `/` and app details at `/apps/{slug}`. |
| `STORE_CONSOLE_ENABLED=true` | Developer and admin tools under `/console/`. |
| `STORE_WEB_ORIGIN` | Canonical HTTPS origin, `https://store.neosymbian.org` on Atlas. |
| `STORE_GITHUB_CLIENT_ID`, `STORE_GITHUB_CLIENT_SECRET` | GitHub OAuth app for the console. |
| `STORE_GITHUB_OWNER_ID` | Sole admin's numeric GitHub user ID. On Atlas use `16066667` (`VachaganGrigoryan`). |
| `STORE_WEB_EDGE_SECRET` | Random origin authentication value shared by Cloudflare and the console. |
| `STORE_WEB_TLS_CERT`, `STORE_WEB_TLS_KEY` | Optional certificate and key paths for a direct TLS development server. |
| `STORE_TRUST_CF_IP=true` | Rate-limit by Cloudflare's `CF-Connecting-IP`. Set it only where every request comes through the tunnel (Atlas: the API listens on loopback). |

Register the OAuth app with the callback
`https://store.neosymbian.org/console/auth/github/callback`. Store its config
in the API-only Atlas Secret `nsstore-console-env`, sourced from an
operator-owned mode-`0600` env file. In Cloudflare, set a request header
transform that overwrites `X-Neo-Store-Origin` with `STORE_WEB_EDGE_SECRET`
for HTTPS requests on the Store hostname to `/console` and `/console/…`.
Keep the web routes on HTTPS and retain the existing HTTP exception for
`/v1/` and `/dl/`. Confirm the edge upload limit covers one 64 MiB SIS plus
form overhead. The console sends each package or artwork file separately.

Enable the catalogue first and recheck the signed API and NeoDebug download.
Then enable the console and verify sign-in with the owner and a non-owner
GitHub account. Confirm a direct origin request with only a spoofed
`X-Forwarded-Proto` cannot reach the console. Disable the feature flags or
restore the previous image to roll back the web surfaces.

An existing CLI-managed listing becomes editable in the console after an
operator binds it to a signed-in developer's numeric GitHub ID. Run
`neostore admin bind-app --app SLUG --github-id ID` with the production
database and owner settings. The published developer identity stays attached
to the existing listing. New web listings use their creator's verified
GitHub identity and go through review before publication.

### ST1 release handoff

NeoDebug 0.1.1 is the sole verified classic release as of 2026-11-30. The
public index and detached approval verified against the production Store key.
Two HTTP `206` responses for `bytes=0-262143` and `bytes=262144-1390631`
reassembled to the original 1,390,632-byte SIS. Its SHA-256 is
`d5a90db4801600b6f8073cb396620b4d198d13453948be6de500c49afbc40643`.
[Public release](https://store.neosymbian.org/v1/apps/neodebug)

NeoTube 0.4.0 and NeoMusic 0.4.5 are deferred pending credential or OAuth
client clearance and bundled-component provenance. Atlas operators can find
the private ST1 clearance records under
`/DATA/prod/nsstore/release-evidence/st1-20261130`. The ST1 gate still requires
three verified listings. ST2's SIS workflow can proceed using test fixtures.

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

Include the final clearance record and public redistribution notices in the
first import. Reimporting the same release preserves its stored metadata.
In production, stage a new app as `draft` to check its imported digest and
detached approval privately. Confirm it is absent from the public index and
its detail and download paths return `404`. Change the listing to `listed`
and reimport with the same release metadata to publish it. Verify the public
index and approval below, then resume a ranged download with `If-Range` and
the strong ETag from `HEAD /dl/{sha256}`. Reassemble the ranges and compare
size and SHA-256 with the original SIS.

## Phone API

| Request | Response |
| --- | --- |
| `GET /v1/index?abi=&device=` | JSON array of listing summaries in ID order, signed (`X-Neo-Sig`). `abi` defaults to `e32-aarch32`, `device` (a code name such as `bonito`) to any device. |
| `GET /v1/apps/{id}` | Summary and detail, including `developer`, `texts` keyed by locale, `licence`, `source_url`, `banner`, ordered `screenshots`, every approved `releases` entry, `rating_histogram` (one to five stars) and up to three `top_reviews`. |
| `GET /v1/apps/{id}/reviews?sort=new\|high\|low&cursor=` | `{reviews, next}`: 20 visible reviews with text per page. Pass `next` back as `cursor`; it is empty on the last page. |
| `POST /v1/apps/{id}/rating` | A device rating, see [Ratings](#ratings). `204`, `409` for a replay, `400` for a bad signature or field. |
| `POST /v1/apps/{id}/reviews/{key}/report` | A device's report on the review by device key `{key}` (64 hex digits). `204`. |
| `POST /v1/updates` | Body `{abi, device, installed: [{uid, code}]}` with at most 500 pairs. Returns the newest approved release with a greater code for each installed UID, as release objects with `id` (the listing). |
| `GET /v1/featured` | Object with ordered `banners` and `collections`, including summaries in each collection. |
| `GET /v1/categories` | JSON array of categories in slug order. |
| `GET /v1/search?q=…` | Up to 50 listing summaries ranked by full-text relevance, breaking ties by ID. |
| `GET /img/{sha256}?w=192&fmt=png` | A resized image from a published listing or banner. |
| `GET /dl/{sha256}`, `HEAD /dl/{sha256}` | Original bytes of an approved package on a listed app. Supports single byte ranges and a strong SHA-256 ETag. |
| `GET /healthz` | `200` while the database answers; the readiness probe. |

The summary includes `id`, `name`, `summary`, `kind`, `platform`,
`category` and `icon`. `uid`, `version`, `code`, `size`, package
`sha256`, `abi` and `format` identify the newest approved release the
requested ABI and device can run, or are null. `key` is a NeoSymbian app's
neoui key. `rating` is the mean of visible ratings (null without any) and
`rating_count` their number. Detail lists approved releases per ABI, newest
first. Each release has `abi`, `devices` (empty means every device),
`caps`, `approved_system_caps`, a `download` path and an `approval` object.
Decode its `payload` and `signature` using standard padded base64 and verify
Ed25519 over `neostore-sis-approval-v1` + one NUL byte + the exact decoded
payload. The same detached record approves SIS and `.npk` releases; its
`format` says which. After checking the signature, compare the signed UID and
digest against the package. Grant only the system capabilities in
`approved_system_caps`. Legacy signer information is not a grant.

POST bodies are JSON objects with no unknown fields, at most 8 KiB (64 KiB
for updates). Each client address may send a burst of 30 POSTs, then one
every two seconds. Each device key may send a burst of 5 ratings or reports,
then one a minute. Beyond that the server answers `429`.

Verify the index's `X-Neo-Sig` using the store public key. Decode the header as
standard padded base64 and verify the Ed25519 signature against the exact JSON
response bytes after HTTP gzip decompression, before parsing. Keep the same
bytes for offline use. The weak ETag identifies those bytes and is shared by
gzip and uncompressed responses. Send it in `If-None-Match` to revalidate.
The server keeps each signed index until the catalogue, a release or a rating
changes.

Image references contain the lowercase SHA-256 of the original media. Icons
and banners give the digest directly. Screenshot entries also carry dimensions,
MIME type and size. Omit `w` to use the source width, or specify an output width
from 1 to 4096 subject to the pixel limit. `fmt` defaults to `png`. Use
`fmt=argb` for row-major, straight-alpha A, R, G, B bytes. Read
`X-Neo-Width` and `X-Neo-Height` to get the output dimensions.

### Ratings

A phone makes an Ed25519 device key on first run. A rating is
`{stars, text, version, ts, pubkey, sig}`:
- `stars` is 1 to 5;
- `text` holds at most 2000 bytes of UTF-8 without NUL, and may be empty;
- `version` is the installed version;
- `ts` is Unix seconds, within ten minutes of the server clock;
- `pubkey` and `sig` are standard base64.

`sig` is Ed25519 over these bytes:

```
"neostore-rating-v1" 0x00 app-id 0x00 stars 0x00 version 0x00 ts 0x00 text
```

`stars` and `ts` are written in decimal. A device has one rating per app. A
later `ts` replaces it, and an equal or earlier one is a replay (`409`). A
review the admin hid stays hidden when its device posts again. A report is
`{reason, ts, pubkey, sig}` with a reason of at most 500 bytes. Its `sig`
covers these bytes:

```
"neostore-report-v1" 0x00 app-id 0x00 reviewed-key-hex 0x00 ts 0x00 reason
```

## NeoSymbian packages (.npk)

The phone's package format is described in docs `apps/store.md`. The server
checks every rule it can before review:
- `manifest.toml` is the first entry and is stored uncompressed. Its format
  is `1` and its `[package]` is complete, `abi` included;
- the package is at most 64 MiB, unpacks to at most 256 MiB and holds no
  unsafe or duplicate names;
- every entry is listed with its sha256;
- each `[[exe]]` agrees with its E32 header on uid3, SID, VID and
  capabilities;
- targets stay inside `\sys\bin`, `\resource\apps\<key>\` and
  `\private\<sid>\`;
- the package UID and every UID3 and SID come from the store's block,
  `0xE1000000`–`0xE1FFFFFF`.

`META/SIGNATURE` is 96 bytes: the developer's Ed25519 public key, then the
signature over these bytes:

```
"neostore-npk-v1" 0x00 sha256(manifest.toml) { name 0x00 sha256(entry) }
```

The braces repeat for every other entry except `META/*`, sorted by name
bytes, with raw 32-byte digests. The key must be registered and active for
the uploading developer. That developer must hold the package UID and every
UID3 and SID. The manifest `code` must rise within each ABI. Approval signs
the detached record above and grants the system capabilities the reviewer
ticks.

Developers manage keys and UID blocks under `/console/keys`. Operators can do
the same from the CLI:

```sh
neostore admin dev-key add --github-id ID --pubkey HEX_OR_BASE64 --label "Build machine"
neostore admin dev-key revoke --pubkey HEX_OR_BASE64
neostore admin uid-range --github-id ID [--another]
```

`neostore admin import` also accepts an `.npk` `release.package` on a `neo`
listing, signed by a registered key.

## Publishing from CI (ST17)

`POST /v1/ci/releases?channel=dev|stable` takes an `.npk` from a third-party
repo's CI (docs `apps/store-ci-publishing.md`, NS19). `Authorization: Bearer`
carries a GitHub Actions OIDC token (audience = `STORE_WEB_ORIGIN`) or an
`nst_` API token; `X-Neo-Notes` the release notes (base64, at most 4 KB);
`X-Neo-Source` an unverified source link (API tokens only). The reply is
`{release, app, version, code, channel, state: approved|review, url}`, or
`{error}` with 401, 403, 404, 409, 400, 413 or 429. Developers make links, CI
keys, API tokens and invite codes on an app's Publishing page
(`/console/apps/<app>/publishing`, ST18; the repository id comes from
`GET https://api.github.com/repos/<owner>/<repo>`). Operators can use the CLI:

```sh
neostore admin ci-link add --github-id ID --repository OWNER/REPO --repository-id ID \
  --workflow .github/workflows/neostore.yml [--dev-branch main] [--env neostore] --app SLUG [--app SLUG...]
neostore admin ci-link ls [--github-id ID]
neostore admin ci-link rm LINK
neostore admin ci-key add --link LINK --pubkey HEX_OR_BASE64 --label "CI"
neostore admin token new --github-id ID --app SLUG... --channel dev|stable... [--days 90] [--label TEXT]
neostore admin token revoke TOKEN_ID
```

### Testers (ST19)

A third-party app's Dev releases show only to phones holding one of its
invite codes (8 characters, `neostore://test/<code>`). Phones send them as
`X-Neo-Tests: CODE1,CODE2` (at most 16) on `GET /v1/index`,
`GET /v1/apps/{id}` and `POST /v1/updates`; the apps of the valid codes get
their Dev releases on any channel. Unknown, expired and revoked codes are
ignored. The index stays cached without them: a tester's index is the cached
one with those apps' entries replaced, signed afresh. `channel=dev` alone
still shows Dev releases of apps outside the third-party UID blocks (built-in
0xE0 apps, classic and imported apps); an app in any 0xE1 block, the system
developer's included, needs a code. Each request
counts one use of each valid code it carried.

## Console pages

The console follows the canvas Store page's `store-web-*` boards. Its sidebar
holds My apps, New release, Reviews, Signing keys and Publishing, plus Review queue and
Developers for the admin.

- **My apps** (`/console/`) is one table: version, status, rating and
  installs per live app, then each open or refused submission.
- **New release** (`/console/release`) picks an app and opens its draft's
  release page. After an upload, the page shows what the server read from
  `manifest.toml` or the SIS controller, and flags capabilities that are new
  since the last release.
- **Reviews** (`/console/reviews`) lists the ratings on the developer's own
  apps, read-only, 50 a page (newest first, an "Older reviews" link).
  Moderation is the admin's.
- **Review queue** (`/console/review`) shows what each submission is (new,
  update or listing edit), the capabilities it adds and how long it has
  waited. Reported reviews are listed below it, with Hide and Keep;
  `/console/reports` lists them on their own page.
- **Developers** (`/console/developers`) lists console accounts with their
  apps, active keys, UID range and last activity. The admin can revoke a key
  or suspend an account with a note. Suspension signs the developer out,
  refuses sign-in, and returns their pending submissions with the note. Listed
  apps stay listed. Every suspension is audited in `st2_audit`.

**Admins.** The owner (`STORE_GITHUB_OWNER_ID`) is always an admin and is the
only one who grants or revokes admin rights, from a developer's page
(`console_admins`, audited as `grant-admin` / `revoke-admin`). A granted admin
reviews, approves and signs, moderates reviews and suspends developers. A
granted admin can't suspend the owner or another admin, can't revoke their
keys, and can't approve their own submission. A revoke applies on the
admin's next request.

**Installs** counts download starts per package in `release_downloads`. A
`/dl` response counts once when it is a 200, or a 206 whose range starts at
byte 0. Resumes and HEAD requests don't count. It is not a count of devices
or of completed installs. The counter lives outside `releases`, because that
table's generation trigger would drop the signed index cache on every
download.

The pages use self-hosted Inter (`static/inter.ttf`, OFL-1.1, licence served
beside it) and no third-party requests.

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
