-- SPDX-License-Identifier: Apache-2.0
-- NS23: reports on whole apps (rights/removal, doesn't work, wrong information, harmful), from the phone or the
-- website. Each one has a tracker (NSR-XXXXXX) and a secret status-page token, and a message thread with the store,
-- by web or by mail. A rights request needs an email address.

CREATE TABLE app_reports (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tracker text NOT NULL UNIQUE CHECK (tracker ~ '^NSR-[2-9A-HJ-NP-Z]{6}$'),
    token_hash bytea NOT NULL CHECK (length(token_hash) = 32),
    app_id text NOT NULL REFERENCES apps(id),
    kind text NOT NULL CHECK (kind IN ('rights', 'broken', 'info', 'harmful')),
    name text NOT NULL DEFAULT '',
    email text NOT NULL DEFAULT '',
    via text NOT NULL CHECK (via IN ('phone', 'web')),
    -- sha256 of the phone's key or the client address: only for the rate limit.
    source_hash bytea NOT NULL CHECK (length(source_hash) = 32),
    status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'waiting', 'resolved', 'rejected', 'hidden')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CHECK (kind <> 'rights' OR email <> '')
);
CREATE INDEX app_reports_source ON app_reports (source_hash, created_at);
CREATE INDEX app_reports_queue ON app_reports (status, updated_at DESC);

CREATE TABLE app_report_messages (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    report_id bigint NOT NULL REFERENCES app_reports(id) ON DELETE CASCADE,
    author text NOT NULL CHECK (author IN ('requester', 'store')),
    via text NOT NULL CHECK (via IN ('phone', 'web', 'mail', 'console')),
    body text NOT NULL CHECK (body <> ''),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX app_report_messages_thread ON app_report_messages (report_id, id);
