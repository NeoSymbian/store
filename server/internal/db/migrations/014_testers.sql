-- SPDX-License-Identifier: Apache-2.0
-- ST19 (NS19): Dev releases of third-party apps go only to that app's testers. A phone joins a test with an invite
-- code and sends it in X-Neo-Tests; phones have no accounts (NS03).

CREATE TABLE invite_codes (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    app_id text NOT NULL REFERENCES apps (id),
    code text NOT NULL UNIQUE CHECK (code ~ '^[ABCDEFGHJKMNPQRSTUVWXYZ2-9]{8}$'),
    created_by bigint NOT NULL CHECK (created_by > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    revoked_at timestamptz,
    -- shortcut: the number of requests that carried the code, not phones (they have no ids, NS03); count phones if
    -- they get ids
    uses bigint NOT NULL DEFAULT 0
);
CREATE INDEX invite_codes_app ON invite_codes (app_id);

-- A Dev release is visible to want_channel 'dev' unless its app belongs to a developer other than the system block's
-- holder (a third-party app: testers only), and to the testers of its app (want_tests) on any channel.
CREATE FUNCTION dev_visible(app text, want_channel text, want_tests text[]) RETURNS boolean LANGUAGE sql STABLE AS $$
SELECT app = ANY (want_tests) OR (want_channel = 'dev' AND NOT EXISTS (
    SELECT 1 FROM st2_app_owners o WHERE o.app_id = app AND o.github_id IS DISTINCT FROM
        (SELECT u.github_id FROM uid_ranges u WHERE u.first_uid = 3758096384)))
$$;

-- The same summaries as 011, with the testers' apps.
DROP VIEW listed_app_summaries;
DROP FUNCTION app_summaries(text, text, text, integer[]);

CREATE FUNCTION app_summaries(want_abi text, want_device text, want_channel text, want_protocol integer[],
    want_tests text[] DEFAULT '{}')
RETURNS TABLE (
    id text, name text, summary text, kind text, platform text, category text, icon text,
    package_uid bigint, version text, code bigint, size bigint, sha256 text,
    app_key text, abi text, format text, rating double precision, rating_count bigint, channel text, grade text
) LANGUAGE sql STABLE AS $$
SELECT a.id, t.name, t.summary, a.kind, a.platform, a.category_id, a.icon,
       r.package_uid, r.version, r.code, r.size, r.sha256,
       a.app_key, r.abi, r.format, s.rating, COALESCE(s.n, 0), r.channel, r.grade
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
           rel.code, blob.size, rel.sha256, rel.abi, rel.format, rel.channel, rel.compat->>'grade' AS grade
    FROM releases rel JOIN package_blobs blob ON blob.sha256 = rel.sha256
    WHERE rel.app_id = a.id AND rel.status = 'approved' AND rel.abi = want_abi
      AND (want_device = '' OR cardinality(rel.devices) = 0 OR want_device = ANY (rel.devices))
      AND (rel.channel = 'stable' OR dev_visible(a.id, want_channel, want_tests))
      AND (want_protocol IS NULL OR rel.min_protocol IS NULL OR rel.min_protocol <= want_protocol)
    ORDER BY rel.code DESC
    LIMIT 1
) r ON true
LEFT JOIN LATERAL (
    SELECT round(avg(stars), 2)::double precision AS rating, count(*) AS n
    FROM ratings WHERE app_id = a.id AND NOT hidden
) s ON true
WHERE a.status = 'listed'
  AND (r.abi IS NOT NULL OR NOT EXISTS (
      SELECT 1 FROM releases x WHERE x.app_id = a.id AND x.status = 'approved'))
$$;

CREATE VIEW listed_app_summaries AS SELECT * FROM app_summaries('e32-aarch32', '', 'stable', NULL);
