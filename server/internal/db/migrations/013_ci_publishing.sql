-- SPDX-License-Identifier: Apache-2.0
-- ST17 (NS19): third-party apps publish from a repo's CI. A repo link names the GitHub repo (by its numeric id, so a
-- re-created repo of the same name doesn't inherit it), the workflow, the Dev branch and the Stable environment; CI
-- keys sign only their link's apps; API tokens are kept as sha256 only; OIDC token ids are kept until they expire.

CREATE TABLE repo_links (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    github_id bigint NOT NULL CHECK (github_id > 0),
    provider text NOT NULL DEFAULT 'github' CHECK (provider = 'github'),
    repository text NOT NULL CHECK (repository ~ '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$'),
    repository_id bigint NOT NULL CHECK (repository_id > 0),
    workflow text NOT NULL CHECK (workflow ~ '^\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$'),
    dev_branch text NOT NULL DEFAULT 'main' CHECK (dev_branch <> '' AND length(dev_branch) <= 255),
    stable_env text NOT NULL DEFAULT 'neostore' CHECK (stable_env <> '' AND length(stable_env) <= 255),
    created_at timestamptz NOT NULL DEFAULT now(),
    removed_at timestamptz
);
CREATE INDEX repo_links_repository ON repo_links (repository_id) WHERE removed_at IS NULL;

CREATE TABLE link_apps (
    link_id bigint NOT NULL REFERENCES repo_links (id),
    app_id text NOT NULL REFERENCES apps (id),
    PRIMARY KEY (link_id, app_id)
);

ALTER TABLE developer_keys
    ADD COLUMN kind text NOT NULL DEFAULT 'dev' CHECK (kind IN ('dev', 'ci')),
    ADD COLUMN link_id bigint REFERENCES repo_links (id),
    ADD CHECK ((kind = 'ci') = (link_id IS NOT NULL));

CREATE TABLE api_tokens (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    github_id bigint NOT NULL CHECK (github_id > 0),
    sha256 bytea NOT NULL UNIQUE CHECK (octet_length(sha256) = 32),
    label text NOT NULL DEFAULT '' CHECK (length(label) <= 64),
    apps text[] NOT NULL CHECK (cardinality(apps) > 0),
    channels text[] NOT NULL CHECK (cardinality(channels) > 0 AND channels <@ ARRAY['dev', 'stable']),
    expires_at timestamptz NOT NULL,
    last_used_at timestamptz,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE oidc_jti (
    jti text PRIMARY KEY,
    expires_at timestamptz NOT NULL
);

-- A token upload may name its own source (X-Neo-Source); the console marks it "not verified".
ALTER TABLE releases ADD COLUMN source_verified boolean NOT NULL DEFAULT true;

-- Each accepted CI upload writes a 'ci_upload' audit row on its submission: the rate limits count them, and they mark
-- the submissions a later CI upload may supersede.
CREATE INDEX st2_ci_upload_rate ON st2_audit (actor_id, created_at) WHERE action = 'ci_upload';
CREATE INDEX st2_ci_upload_revision ON st2_audit (revision_id) WHERE action = 'ci_upload';
