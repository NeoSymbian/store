-- SPDX-License-Identifier: Apache-2.0
-- ST20 (NS22-NS24): classic releases carry a grade from their Pixel run; Stable takes only A and B. An admin can
-- hide a listing (a removal request); hidden listings stay hidden through catalogue imports. Grade changes from a
-- regrade run wait as proposals for the owner.

ALTER TABLE releases ADD COLUMN compat jsonb
    CHECK (compat IS NULL OR compat->>'grade' IN ('A', 'B', 'C', 'D', 'untested'));
ALTER TABLE releases ADD CONSTRAINT releases_stable_grade
    CHECK (compat IS NULL OR channel <> 'stable' OR compat->>'grade' IN ('A', 'B'));

ALTER TABLE apps ADD COLUMN hidden boolean NOT NULL DEFAULT false;
ALTER TABLE apps ADD CONSTRAINT apps_hidden_unlisted CHECK (NOT hidden OR status = 'draft');

CREATE TABLE compat_proposals (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    release_id bigint NOT NULL REFERENCES releases(id) ON DELETE CASCADE,
    compat jsonb NOT NULL CHECK (compat->>'grade' IN ('A', 'B', 'C', 'D', 'untested')),
    source text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    decision text CHECK (decision IN ('approved', 'rejected')),
    decided_by bigint,
    decided_at timestamptz
);
CREATE UNIQUE INDEX compat_proposals_open ON compat_proposals (release_id) WHERE decision IS NULL;

-- The same summaries as 009, plus the grade of the release shown.
DROP VIEW listed_app_summaries;
DROP FUNCTION app_summaries(text, text, text, integer[]);

CREATE FUNCTION app_summaries(want_abi text, want_device text, want_channel text, want_protocol integer[])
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
      AND (rel.channel = 'stable' OR want_channel = 'dev')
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
