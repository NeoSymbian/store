// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"

	"github.com/NeoSymbian/store/server/internal/catalog"
	"github.com/jackc/pgx/v5"
)

// Browse pages through published listings with optional text and category filters.
func (d *DB) Browse(ctx context.Context, query, kind, category string, offset, limit int) ([]catalog.Summary, error) {
	rows, err := d.pool.Query(ctx, `WITH search AS (
		SELECT websearch_to_tsquery('simple', $1) AS terms
	), ranked AS (
		SELECT t.app_id, MAX(ts_rank(t.search_document, search.terms)) AS relevance
		FROM app_texts t CROSS JOIN search
		WHERE $1 <> '' AND t.search_document @@ search.terms GROUP BY t.app_id
	)
	SELECT `+summaryColumns+` FROM listed_app_summaries s
	LEFT JOIN ranked r ON r.app_id = s.id
	WHERE ($1 = '' OR r.app_id IS NOT NULL)
	  AND ($2 = '' OR s.kind = $2) AND ($3 = '' OR s.category = $3)
	ORDER BY r.relevance DESC NULLS LAST, lower(s.name) COLLATE "C", s.id COLLATE "C"
	OFFSET $4 LIMIT $5`, query, kind, category, offset, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanSummary)
}
