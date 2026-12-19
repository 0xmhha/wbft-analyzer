package store

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// TestDatasetIndexes: the lookups that a long follow makes frequent have an
// index (a 72-hour follow writes about 200,000 datasets): the datasets of a
// network by kind, which the Follow view lists every 5 s, and the follow
// batches that reference a dataset, which every dataset deletion checks.
// With sequential scans disabled, a lookup without an index still plans one.
func TestDatasetIndexes(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`SELECT id FROM datasets WHERE network_id=1 AND kind='follow'`,
		`SELECT 1 FROM follow_batches WHERE headers_dataset=1`,
		`SELECT 1 FROM follow_batches WHERE observations_dataset=1`,
	} {
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `SET LOCAL enable_seqscan = off`); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `EXPLAIN `+q)
			if err != nil {
				return err
			}
			plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			if text := strings.Join(plan, "\n"); strings.Contains(text, "Seq Scan") {
				t.Errorf("%s: no index:\n%s", q, text)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
