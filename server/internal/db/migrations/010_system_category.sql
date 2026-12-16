-- SPDX-License-Identifier: Apache-2.0
-- ST16: NeoSymbian's own apps get their listings from their first signed build, in this category.

INSERT INTO categories (id, name, kind) VALUES ('system', 'Built-in apps', 'app') ON CONFLICT (id) DO NOTHING;
