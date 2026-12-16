-- SPDX-License-Identifier: Apache-2.0
-- An app whose approved releases are all for other ABIs or devices leaves that index; apps without any release
-- (listings only) stay, as before.
CREATE OR REPLACE FUNCTION app_summaries(want_abi text, want_device text)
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
  AND (r.abi IS NOT NULL OR NOT EXISTS (
      SELECT 1 FROM releases x WHERE x.app_id = a.id AND x.status = 'approved'))
$$;
