-- SPDX-License-Identifier: Apache-2.0

ALTER TABLE apps
    ADD COLUMN package_uid bigint UNIQUE,
    ADD COLUMN package_vendor text,
    ADD CONSTRAINT apps_classic_identity CHECK (
        (package_uid IS NULL AND package_vendor IS NULL) OR
        (platform = 's60' AND package_uid IS NOT NULL AND package_uid BETWEEN 1 AND 4294967295
            AND package_vendor IS NOT NULL AND package_vendor <> '')
    );

CREATE TABLE package_blobs (
    sha256 text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size bigint NOT NULL CHECK (size BETWEEN 1 AND 67108864),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE releases (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    app_id text NOT NULL REFERENCES apps(id),
    code bigint NOT NULL CHECK (code > 0),
    major integer NOT NULL CHECK (major >= 0),
    minor integer NOT NULL CHECK (minor >= 0),
    build integer NOT NULL CHECK (build >= 0),
    format text NOT NULL CHECK (format IN ('sis', 'sisx')),
    sha256 text NOT NULL REFERENCES package_blobs(sha256),
    controller jsonb NOT NULL,
    requested_caps text[] NOT NULL,
    provenance text NOT NULL,
    licence text NOT NULL,
    redistribution_proof bytea NOT NULL,
    approver text NOT NULL,
    notes text NOT NULL,
    status text NOT NULL CHECK (status IN ('draft', 'pending', 'approved', 'rejected')),
    approval_payload bytea,
    approval_signature bytea,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (app_id, major, minor, build),
    UNIQUE (app_id, code),
    UNIQUE (app_id, sha256),
    CHECK (status <> 'approved' OR
        (approval_payload IS NOT NULL AND octet_length(approval_payload) > 0 AND
         approval_signature IS NOT NULL AND octet_length(approval_signature) = 64))
);

CREATE INDEX releases_approved_digest ON releases (sha256) WHERE status = 'approved';
CREATE INDEX releases_approved_app_code ON releases (app_id, code DESC) WHERE status = 'approved';

CREATE OR REPLACE VIEW listed_app_summaries AS
SELECT a.id, t.name, t.summary, a.kind, a.platform, a.category_id AS category, a.icon,
       r.package_uid, r.version, r.code, r.size, r.sha256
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
           rel.code, blob.size, rel.sha256
    FROM releases rel JOIN package_blobs blob ON blob.sha256 = rel.sha256
    WHERE rel.app_id = a.id AND rel.status = 'approved'
    ORDER BY rel.code DESC
    LIMIT 1
) r ON true
WHERE a.status = 'listed';
