-- SPDX-License-Identifier: Apache-2.0
-- ST3 server (.npk releases, developer keys, UID ranges), NS15 abi, ST8 ratings, the index cache generation.
-- Additive for the st2 image: listed_app_summaries keeps its columns (and gains some at the end).

CREATE TABLE developer_keys (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    github_id bigint NOT NULL CHECK (github_id > 0),
    pubkey bytea NOT NULL UNIQUE CHECK (octet_length(pubkey) = 32),
    label text NOT NULL CHECK (length(label) BETWEEN 1 AND 64),
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz
);

CREATE INDEX developer_keys_owner ON developer_keys (github_id);

-- Blocks of third-party UIDs (0xE1000000-0xE1FFFFFF). The allocator serializes on an advisory lock, so blocks never
-- overlap.
CREATE TABLE uid_ranges (
    first_uid bigint PRIMARY KEY CHECK (first_uid BETWEEN 3774873600 AND 3791650815),
    last_uid bigint NOT NULL CHECK (last_uid BETWEEN 3774873600 AND 3791650815),
    github_id bigint NOT NULL CHECK (github_id > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    CHECK (last_uid >= first_uid)
);

CREATE INDEX uid_ranges_owner ON uid_ranges (github_id);

ALTER TABLE apps ADD COLUMN app_key text UNIQUE CHECK (app_key ~ '^[a-z][a-z0-9_.-]{0,15}$');
ALTER TABLE apps DROP CONSTRAINT apps_classic_identity;
ALTER TABLE apps ADD CONSTRAINT apps_package_identity CHECK (
    (package_uid IS NULL AND package_vendor IS NULL AND app_key IS NULL) OR
    (platform = 's60' AND package_uid IS NOT NULL AND package_uid BETWEEN 1 AND 4294967295
        AND package_vendor IS NOT NULL AND package_vendor <> '' AND app_key IS NULL) OR
    (platform = 'neo' AND package_uid IS NOT NULL AND package_uid BETWEEN 3774873600 AND 3791650815
        AND package_vendor IS NOT NULL AND package_vendor <> '' AND app_key IS NOT NULL)
);

ALTER TABLE releases DROP CONSTRAINT releases_format_check;
ALTER TABLE releases ADD CONSTRAINT releases_format_check CHECK (format IN ('sis', 'sisx', 'npk'));
ALTER TABLE releases
    ADD COLUMN abi text NOT NULL DEFAULT 'e32-aarch32' CHECK (abi IN ('e32-aarch32', 'elf64')),
    ADD COLUMN devices text[] NOT NULL DEFAULT '{}',
    ADD COLUMN dev_key_id bigint REFERENCES developer_keys (id),
    ADD COLUMN approved_system_caps text[] NOT NULL DEFAULT '{}';
-- One release line per ABI (NS15): codes and versions are unique within an ABI.
ALTER TABLE releases DROP CONSTRAINT releases_app_id_code_key;
ALTER TABLE releases DROP CONSTRAINT releases_app_id_major_minor_build_key;
ALTER TABLE releases ADD CONSTRAINT releases_app_abi_code UNIQUE (app_id, abi, code);
ALTER TABLE releases ADD CONSTRAINT releases_app_abi_version UNIQUE (app_id, abi, major, minor, build);
DROP INDEX releases_approved_app_code;
CREATE INDEX releases_approved_app_code ON releases (app_id, abi, code DESC) WHERE status = 'approved';

-- ST8: one signed rating per device key per app (NS03).
CREATE TABLE ratings (
    app_id text NOT NULL REFERENCES apps (id) ON DELETE CASCADE,
    pubkey bytea NOT NULL CHECK (octet_length(pubkey) = 32),
    stars smallint NOT NULL CHECK (stars BETWEEN 1 AND 5),
    body text NOT NULL DEFAULT '' CHECK (length(body) <= 2000),
    version text NOT NULL CHECK (length(version) <= 32),
    ts bigint NOT NULL,
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    hidden boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (app_id, pubkey)
);

CREATE INDEX ratings_visible ON ratings (app_id, updated_at DESC) WHERE NOT hidden;

CREATE TABLE rating_reports (
    app_id text NOT NULL,
    pubkey bytea NOT NULL,
    reporter bytea NOT NULL CHECK (octet_length(reporter) = 32),
    reason text NOT NULL DEFAULT '' CHECK (length(reason) <= 500),
    resolved boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (app_id, pubkey, reporter),
    FOREIGN KEY (app_id, pubkey) REFERENCES ratings (app_id, pubkey) ON DELETE CASCADE
);

CREATE INDEX rating_reports_open ON rating_reports (created_at) WHERE NOT resolved;

-- The signed index is cached per generation; every catalogue write bumps it.
CREATE TABLE catalogue_state (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    generation bigint NOT NULL
);

INSERT INTO catalogue_state (id, generation) VALUES (true, 1);

CREATE FUNCTION bump_catalogue_generation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE catalogue_state SET generation = generation + 1;
    RETURN NULL;
END
$$;

CREATE TRIGGER apps_generation AFTER INSERT OR UPDATE OR DELETE ON apps
    FOR EACH STATEMENT EXECUTE FUNCTION bump_catalogue_generation();
CREATE TRIGGER app_texts_generation AFTER INSERT OR UPDATE OR DELETE ON app_texts
    FOR EACH STATEMENT EXECUTE FUNCTION bump_catalogue_generation();
CREATE TRIGGER releases_generation AFTER INSERT OR UPDATE OR DELETE ON releases
    FOR EACH STATEMENT EXECUTE FUNCTION bump_catalogue_generation();
CREATE TRIGGER ratings_generation AFTER INSERT OR UPDATE OR DELETE ON ratings
    FOR EACH STATEMENT EXECUTE FUNCTION bump_catalogue_generation();

-- Listing summaries with the newest approved release this ABI and device can run ('' = any device).
DROP VIEW listed_app_summaries;

CREATE FUNCTION app_summaries(want_abi text, want_device text)
RETURNS TABLE (
    id text, name text, summary text, kind text, platform text, category text, icon text,
    package_uid bigint, version text, code bigint, size bigint, sha256 text,
    app_key text, abi text, format text, rating double precision, rating_count bigint
) LANGUAGE sql STABLE AS $$
SELECT a.id, t.name, t.summary, a.kind, a.platform, a.category_id, a.icon,
       r.package_uid, r.version, r.code, r.size, r.sha256,
       a.app_key, r.abi, r.format, s.rating, COALESCE(s.n, 0)
FROM apps a
JOIN LATERAL (
    SELECT name, summary
    FROM app_texts
    WHERE app_id = a.id
    ORDER BY (lower(lang) = 'en') DESC, lang COLLATE "C"
    LIMIT 1
) t ON true
LEFT JOIN LATERAL (
    SELECT a.package_uid, format('%s.%s.%s', rel.major, rel.minor, rel.build) AS version,
           rel.code, blob.size, rel.sha256, rel.abi, rel.format
    FROM releases rel JOIN package_blobs blob ON blob.sha256 = rel.sha256
    WHERE rel.app_id = a.id AND rel.status = 'approved' AND rel.abi = want_abi
      AND (want_device = '' OR cardinality(rel.devices) = 0 OR want_device = ANY (rel.devices))
    ORDER BY rel.code DESC
    LIMIT 1
) r ON true
LEFT JOIN LATERAL (
    SELECT round(avg(stars), 2)::double precision AS rating, count(*) AS n
    FROM ratings WHERE app_id = a.id AND NOT hidden
) s ON true
WHERE a.status = 'listed'
$$;

CREATE VIEW listed_app_summaries AS SELECT * FROM app_summaries('e32-aarch32', '');
