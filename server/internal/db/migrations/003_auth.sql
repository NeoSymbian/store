-- SPDX-License-Identifier: Apache-2.0

CREATE TABLE console_accounts (
    github_id bigint PRIMARY KEY CHECK (github_id > 0),
    github_login text NOT NULL CHECK (length(github_login) BETWEEN 1 AND 128)
);

CREATE TABLE console_oauth_flows (
    state_hash bytea PRIMARY KEY CHECK (octet_length(state_hash) = 32),
    binding_hash bytea NOT NULL CHECK (octet_length(binding_hash) = 32),
    verifier text NOT NULL CHECK (length(verifier) = 43),
    expires_at timestamptz NOT NULL
);

CREATE INDEX console_oauth_flows_expiration ON console_oauth_flows(expires_at);

CREATE TABLE console_sessions (
    token_hash bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    github_id bigint NOT NULL REFERENCES console_accounts(github_id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);

CREATE INDEX console_sessions_expiration ON console_sessions(expires_at);
