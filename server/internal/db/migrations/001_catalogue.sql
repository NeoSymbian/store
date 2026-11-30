-- SPDX-License-Identifier: Apache-2.0

CREATE TABLE developers (
    id text PRIMARY KEY,
    name text NOT NULL
);

CREATE TABLE categories (
    id text PRIMARY KEY,
    name text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('app', 'game')),
    UNIQUE (id, kind)
);

CREATE TABLE blobs (
    sha256 text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    mime text NOT NULL,
    size bigint NOT NULL CHECK (size > 0),
    width integer NOT NULL CHECK (width > 0),
    height integer NOT NULL CHECK (height > 0),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE apps (
    id text PRIMARY KEY,
    developer_id text NOT NULL REFERENCES developers(id),
    platform text NOT NULL CHECK (platform IN ('neo', 's60')),
    kind text NOT NULL CHECK (kind IN ('app', 'game')),
    category_id text NOT NULL,
    licence text NOT NULL DEFAULT '',
    source_url text NOT NULL DEFAULT '',
    icon text REFERENCES blobs(sha256),
    banner text REFERENCES blobs(sha256),
    status text NOT NULL CHECK (status IN ('listed', 'draft')),
    FOREIGN KEY (category_id, kind) REFERENCES categories(id, kind) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE app_texts (
    app_id text NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    lang text NOT NULL,
    name text NOT NULL,
    caption text NOT NULL,
    summary text NOT NULL,
    description text NOT NULL,
    search_document tsvector GENERATED ALWAYS AS (
        setweight(to_tsvector('simple', name), 'A') ||
        setweight(to_tsvector('simple', summary), 'B') ||
        setweight(to_tsvector('simple', description), 'C')
    ) STORED,
    PRIMARY KEY (app_id, lang)
);

CREATE INDEX app_texts_search ON app_texts USING gin (search_document);

CREATE TABLE screenshots (
    app_id text NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
    position integer NOT NULL CHECK (position >= 0),
    blob_sha256 text NOT NULL REFERENCES blobs(sha256),
    PRIMARY KEY (app_id, position)
);

CREATE TABLE collections (
    id text PRIMARY KEY,
    name text NOT NULL,
    position integer NOT NULL CHECK (position >= 0)
);

CREATE TABLE collection_apps (
    collection_id text NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    app_id text NOT NULL REFERENCES apps(id),
    position integer NOT NULL CHECK (position >= 0),
    PRIMARY KEY (collection_id, position),
    UNIQUE (collection_id, app_id)
);

CREATE TABLE featured_banners (
    id text PRIMARY KEY,
    title text NOT NULL,
    app_id text NOT NULL REFERENCES apps(id),
    blob_sha256 text REFERENCES blobs(sha256),
    position integer NOT NULL CHECK (position >= 0)
);

CREATE VIEW listed_app_summaries AS
SELECT a.id, t.name, t.summary, a.kind, a.platform, a.category_id AS category, a.icon
FROM apps a
JOIN LATERAL (
    SELECT name, summary
    FROM app_texts
    WHERE app_id = a.id
    ORDER BY (lower(lang) = 'en') DESC, lang COLLATE "C"
    LIMIT 1
) t ON true
WHERE a.status = 'listed';
