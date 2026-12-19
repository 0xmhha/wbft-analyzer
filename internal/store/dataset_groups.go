package store

import (
	"context"
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// FollowSummary summarizes the child datasets of one follow: the header and
// observation captures its batches reference, two per batch, which a long
// follow has by the hundred thousand. Only children of the kinds asked for
// are counted; From and To are the first and last index of the batches that
// reference them, nil without such children.
type FollowSummary struct {
	Dataset  int64             `json:"dataset_id"`
	Name     string            `json:"name"`
	Status   string            `json:"status"`
	Children int64             `json:"children"`
	Kinds    []FollowChildKind `json:"kinds"`
	From     *string           `json:"from_index"`
	To       *string           `json:"to_index"`
}

// FollowChildKind is the number of a follow's children of one kind.
type FollowChildKind struct {
	Kind  string `json:"kind"`
	Count int64  `json:"count"`
}

// FollowChildCursor is the position after a child dataset in batch order:
// the first index of its batch and its ID.
type FollowChildCursor struct {
	Index   string `json:"index"`
	Dataset int64  `json:"dataset"`
}

// FollowChildPage is a page of a follow's child datasets, the follow's
// summary, and the position after the page, nil at the end.
type FollowChildPage struct {
	Datasets []Dataset
	Follow   FollowSummary
	Next     *FollowChildCursor
}

// followChildrenSQL gives (follow, from_index, to_index, id, kind) for each
// child dataset of the network that a follow batch references, of the kinds
// $2 (all when NULL), and of the follow $3 (all when NULL). A dataset that
// is both captures of a batch is given once.
const followChildrenSQL = `SELECT b.dataset_id AS follow,b.from_index,b.to_index,d.id,d.kind FROM follow_batches b JOIN datasets d ON d.id=b.headers_dataset
 WHERE d.network_id=$1 AND ($2::text[] IS NULL OR d.kind=ANY($2)) AND ($3::bigint IS NULL OR b.dataset_id=$3)
 UNION ALL
 SELECT b.dataset_id,b.from_index,b.to_index,d.id,d.kind FROM follow_batches b JOIN datasets d ON d.id=b.observations_dataset
 WHERE d.network_id=$1 AND ($2::text[] IS NULL OR d.kind=ANY($2)) AND ($3::bigint IS NULL OR b.dataset_id=$3) AND b.observations_dataset<>b.headers_dataset`

// followSummarySQL summarizes followChildrenSQL by follow, in follow order.
// It counts the children by batch, as a page lists them: CommitFollow binds
// each child to the one batch whose range it holds, so a follow references
// each child once, and counting distinct datasets would only add a sort of
// every child.
const followSummarySQL = `WITH c AS (` + followChildrenSQL + `),
 k AS (SELECT follow,kind,count(*) AS n,min(from_index) AS lo,max(to_index) AS hi FROM c GROUP BY follow,kind)
 SELECT k.follow,f.name,f.status,sum(k.n)::bigint,min(k.lo)::text,max(k.hi)::text,array_agg(k.kind ORDER BY k.kind),array_agg(k.n ORDER BY k.kind)
 FROM k JOIN datasets f ON f.id=k.follow GROUP BY k.follow,f.name,f.status ORDER BY k.follow`

// kindsParam is the kinds as a query parameter: NULL for any kind.
func kindsParam(kinds []string) any {
	if len(kinds) == 0 {
		return nil
	}
	return kinds
}

func followSummaries(ctx context.Context, tx pgx.Tx, networkID int64, kinds []string, follow any) ([]FollowSummary, error) {
	rows, err := tx.Query(ctx, followSummarySQL, networkID, kindsParam(kinds), follow)
	if err != nil {
		return nil, err
	}
	return collect(rows, func(r pgx.CollectableRow) (FollowSummary, error) {
		var f FollowSummary
		var kinds []string
		var counts []int64
		err := r.Scan(&f.Dataset, &f.Name, &f.Status, &f.Children, &f.From, &f.To, &kinds, &counts)
		f.Kinds = make([]FollowChildKind, len(kinds))
		for i := range kinds {
			f.Kinds[i] = FollowChildKind{Kind: kinds[i], Count: counts[i]}
		}
		return f, err
	})
}

// DatasetGroups lists a network's datasets of any of the kinds (every kind
// without one) that no follow batch references, without the children of
// follows, and summarizes those children by follow: a long follow's
// children would otherwise make up nearly the whole list. Both come from
// one snapshot, so the children of a batch committed meanwhile are in the
// list or in the summary, never in both or neither.
func (s *Store) DatasetGroups(ctx context.Context, networkID int64, kinds ...string) (ds []Dataset, follows []FollowSummary, err error) {
	query := `SELECT ` + datasetColumns + ` FROM datasets WHERE network_id=$1`
	args := []any{networkID}
	if len(kinds) > 0 {
		query += ` AND kind=ANY($2)`
		args = append(args, kinds)
	}
	query += ` AND NOT EXISTS(SELECT 1 FROM follow_batches b WHERE b.headers_dataset=datasets.id)
 AND NOT EXISTS(SELECT 1 FROM follow_batches b WHERE b.observations_dataset=datasets.id) ORDER BY id`
	err = pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, args...)
		if err != nil {
			return err
		}
		if ds, err = collect(rows, scanDataset); err != nil {
			return err
		}
		follows, err = followSummaries(ctx, tx, networkID, kinds, nil)
		return err
	})
	return ds, follows, err
}

// FollowChildren returns at most limit child datasets of the network's
// follow dataset follow, of any of the kinds (every kind without one), in
// batch order (the first index of the batch, then the ID), with the
// follow's summary for the kinds. The page starts after the position
// after, or else at the batch that holds index from (the first batch
// ending at or after it), or else at the first batch. A follow that is not
// one of the network is ErrNotFound.
func (s *Store) FollowChildren(ctx context.Context, networkID, follow int64, kinds []string, from *uint64, after *FollowChildCursor, limit int) (FollowChildPage, error) {
	page := FollowChildPage{Datasets: []Dataset{}}
	low, lowID, end := "-1", int64(0), "0"
	if after != nil {
		if _, err := strconv.ParseUint(after.Index, 10, 64); err != nil {
			return page, errors.New("store: invalid follow child cursor")
		}
		low, lowID = after.Index, after.Dataset
	}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		page.Follow = FollowSummary{Dataset: follow, Kinds: []FollowChildKind{}}
		err := tx.QueryRow(ctx, `SELECT name,status FROM datasets WHERE id=$1 AND network_id=$2 AND kind='follow'`, follow, networkID).Scan(&page.Follow.Name, &page.Follow.Status)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if after == nil && from != nil {
			// Batches do not overlap: the one that holds from starts at
			// the last first index at or before it, and is on the page
			// (every ID is above 0). Batches that end before from are not.
			end = strconv.FormatUint(*from, 10)
			if err = tx.QueryRow(ctx, `SELECT COALESCE(max(from_index),-1)::text FROM follow_batches WHERE dataset_id=$1 AND from_index<=$2::numeric`, follow, end).Scan(&low); err != nil {
				return err
			}
		}
		// The page is chosen first; the node metadata of datasetColumns is
		// computed for its rows only.
		query := `SELECT ` + datasetColumns + `,p.at::text FROM (
 SELECT c.from_index AS at,c.id AS child FROM (` + followChildrenSQL + `) c
 WHERE (c.from_index>$4::numeric OR (c.from_index=$4::numeric AND c.id>$5)) AND c.to_index>=$6::numeric
 ORDER BY c.from_index,c.id LIMIT $7) p JOIN datasets ON datasets.id=p.child ORDER BY p.at,p.child`
		rows, err := tx.Query(ctx, query, networkID, kindsParam(kinds), follow, low, lowID, end, limit+1)
		if err != nil {
			return err
		}
		var at []string
		ds, err := collect(rows, func(r pgx.CollectableRow) (Dataset, error) {
			var d Dataset
			var index string
			err := r.Scan(&d.ID, &d.NetworkID, &d.Name, &d.Kind, &d.Status, &d.Progress, &d.Error, &d.Metadata, &d.UpdatedAt, &d.Nodes, &d.CopyNodes, &index)
			at = append(at, index)
			return d, err
		})
		if err != nil {
			return err
		}
		if len(ds) > limit {
			ds, at = ds[:limit], at[:limit]
			page.Next = &FollowChildCursor{Index: at[limit-1], Dataset: ds[limit-1].ID}
		}
		page.Datasets = append(page.Datasets, ds...)
		summaries, err := followSummaries(ctx, tx, networkID, kinds, follow)
		if err != nil {
			return err
		}
		if len(summaries) == 1 {
			page.Follow = summaries[0]
		}
		return nil
	})
	return page, err
}
