-- SPDX-License-Identifier: Apache-2.0

-- Download starts per package, for the console's Installs column. A separate table: releases has a generation
-- trigger, and a counter there would drop the signed index cache on every download.
CREATE TABLE release_downloads (
    sha256 text PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    downloads bigint NOT NULL DEFAULT 0 CHECK (downloads >= 0)
);

-- An admin can suspend a developer: no sign-in and no new submissions. Listed apps stay listed.
ALTER TABLE console_accounts
    ADD COLUMN suspended_at timestamptz,
    ADD COLUMN suspended_note text NOT NULL DEFAULT '' CHECK (length(suspended_note) <= 2000);
