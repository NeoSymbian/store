-- SPDX-License-Identifier: Apache-2.0

-- Admins besides the owner (STORE_GITHUB_OWNER_ID, always an admin). Only the owner grants or revokes.
CREATE TABLE console_admins (
    github_id bigint PRIMARY KEY REFERENCES console_accounts (github_id) ON DELETE CASCADE,
    granted_by bigint NOT NULL,
    granted_at timestamptz NOT NULL DEFAULT now()
);
