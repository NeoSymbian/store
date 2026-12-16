-- SPDX-License-Identifier: Apache-2.0
-- NS18: NeoSymbian's own apps as store packages. Their ROM UIDs (0xE0000000-0xE0FFFFFF) become a store block, held by
-- the system developer; releases get a channel (stable | dev) and the neoui protocol they need.

ALTER TABLE uid_ranges DROP CONSTRAINT uid_ranges_first_uid_check;
ALTER TABLE uid_ranges DROP CONSTRAINT uid_ranges_last_uid_check;
ALTER TABLE uid_ranges ADD CONSTRAINT uid_ranges_first_uid_check CHECK (first_uid BETWEEN 3758096384 AND 3791650815);
ALTER TABLE uid_ranges ADD CONSTRAINT uid_ranges_last_uid_check CHECK (last_uid BETWEEN 3758096384 AND 3791650815);

ALTER TABLE apps DROP CONSTRAINT apps_package_identity;
ALTER TABLE apps ADD CONSTRAINT apps_package_identity CHECK (
    (package_uid IS NULL AND package_vendor IS NULL AND app_key IS NULL) OR
    (platform = 's60' AND package_uid IS NOT NULL AND package_uid BETWEEN 1 AND 4294967295
        AND package_vendor IS NOT NULL AND package_vendor <> '' AND app_key IS NULL) OR
    (platform = 'neo' AND package_uid IS NOT NULL AND package_uid BETWEEN 3758096384 AND 3791650815
        AND package_vendor IS NOT NULL AND package_vendor <> '' AND app_key IS NOT NULL)
);

ALTER TABLE releases
    ADD COLUMN channel text NOT NULL DEFAULT 'stable' CHECK (channel IN ('stable', 'dev')),
    ADD COLUMN min_protocol integer[] CHECK (min_protocol IS NULL OR cardinality(min_protocol) = 2);

-- want_channel 'dev' sees both channels; want_protocol NULL doesn't filter (the website, older phones).
DROP VIEW listed_app_summaries;
DROP FUNCTION app_summaries(text, text);

CREATE FUNCTION app_summaries(want_abi text, want_device text, want_channel text, want_protocol integer[])
RETURNS TABLE (
    id text, name text, summary text, kind text, platform text, category text, icon text,
    package_uid bigint, version text, code bigint, size bigint, sha256 text,
    app_key text, abi text, format text, rating double precision, rating_count bigint, channel text
) LANGUAGE sql STABLE AS $$
SELECT a.id, t.name, t.summary, a.kind, a.platform, a.category_id, a.icon,
       r.package_uid, r.version, r.code, r.size, r.sha256,
       a.app_key, r.abi, r.format, s.rating, COALESCE(s.n, 0), r.channel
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
           rel.code, blob.size, rel.sha256, rel.abi, rel.format, rel.channel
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
