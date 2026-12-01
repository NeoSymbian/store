-- SPDX-License-Identifier: Apache-2.0

-- The web editor needs an initial category for both kinds of submission.
INSERT INTO categories (id, name, kind) VALUES ('tools', 'Tools', 'app'), ('arcade', 'Arcade', 'game')
ON CONFLICT (id) DO NOTHING;

CREATE TABLE st2_app_owners (
    app_id text PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    developer_id text NOT NULL REFERENCES developers(id),
    github_id bigint NOT NULL CHECK (github_id > 0)
);

CREATE INDEX st2_app_owners_github ON st2_app_owners (github_id);

CREATE TABLE st2_submissions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner_id bigint NOT NULL CHECK (owner_id > 0),
    owner_login text NOT NULL,
    slug text NOT NULL CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$'),
    status text NOT NULL CHECK (status IN (
        'draft', 'pending', 'changes_requested', 'rejected', 'approved', 'discarded'
    )),
    base_revision text NOT NULL,
    payload jsonb NOT NULL,
    review_note text NOT NULL DEFAULT '',
    supersedes bigint REFERENCES st2_submissions(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX st2_owner_open_submission ON st2_submissions (owner_id, slug) WHERE status IN ('draft', 'pending');
CREATE INDEX st2_owner_history ON st2_submissions (owner_id, id DESC);
CREATE INDEX st2_review_queue ON st2_submissions (id) WHERE status = 'pending';

CREATE TABLE st2_staged_blobs (
    owner_id bigint NOT NULL CHECK (owner_id > 0),
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size bigint NOT NULL CHECK (size > 0),
    ready boolean NOT NULL DEFAULT false,
    touched_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (owner_id, sha256)
);

CREATE TABLE st2_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    revision_id bigint REFERENCES st2_submissions(id),
    actor_id bigint NOT NULL CHECK (actor_id > 0),
    app_id text NOT NULL,
    action text NOT NULL,
    note text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX st2_submission_rate ON st2_audit (actor_id, created_at) WHERE action = 'submit';
