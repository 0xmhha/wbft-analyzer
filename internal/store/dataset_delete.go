package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/0xmhha/wbft-analyzer/internal/inputs"
	"github.com/jackc/pgx/v5"
)

var ErrDatasetReferenced = errors.New("dataset is referenced by a follow capture")
var ErrDatasetConfirm = errors.New("dataset name confirmation does not match")

// ErrDatasetChildren is a follow dataset deleted alone while it has child
// datasets.
var ErrDatasetChildren = errors.New("dataset is a follow with child datasets; delete them with it explicitly")

type DatasetDeletion struct {
	Dataset  int64      `json:"dataset_id"`
	Network  int64      `json:"network_id"`
	Name     string     `json:"name"`
	Status   string     `json:"status"`
	Files    int64      `json:"input_files"`
	Bytes    int64      `json:"input_bytes"`
	Created  time.Time  `json:"created_at"`
	Finished *time.Time `json:"finished_at"`
}

const deletionColumns = `dataset_id,network_id,name,status,files,bytes,created_at,finished_at`

func scanDeletion(row pgx.Row) (DatasetDeletion, error) {
	var d DatasetDeletion
	e := row.Scan(&d.Dataset, &d.Network, &d.Name, &d.Status, &d.Files, &d.Bytes, &d.Created, &d.Finished)
	return d, e
}
func (s *Store) DatasetDeletion(ctx context.Context, network, id int64) (DatasetDeletion, error) {
	rows, e := s.pool.Query(ctx, `SELECT `+deletionColumns+` FROM dataset_deletions WHERE network_id=$1 AND dataset_id=$2`, network, id)
	if e != nil {
		return DatasetDeletion{}, e
	}
	return one(rows, func(r pgx.CollectableRow) (DatasetDeletion, error) { return scanDeletion(r) })
}

// DeleteDataset fences imports and replays, commits deletion intent, cleans
// only an owned namespace, then removes rows. Failed cleanup is retryable.
// A follow dataset with child datasets (the header and observation
// captures of its batches) is ErrDatasetChildren: deleting it alone would
// leave them behind, referenced by nothing. DeleteDatasetWithChildren
// deletes it with them.
func (s *Store) DeleteDataset(ctx context.Context, network, id int64, confirm string) (DatasetDeletion, error) {
	return s.deleteDataset(ctx, network, id, confirm, false)
}

// DeleteDatasetWithChildren is DeleteDataset that deletes a follow dataset
// together with its child datasets. Each child is fenced and checked as a
// dataset deleted alone. The intents commit by batches of deletionBatch
// children, each batch in a transaction that holds its children's locks
// (transaction locks, released at commit), the follow's intent with the
// first batch. Then the owned namespaces are cleaned and the rows go, in
// transactions of at most deletionBatch children, while the follow's lock
// is held; the follow's rows go last.
//
// A follow with at most deletionBatch children commits every intent at
// once: a child that cannot be deleted leaves everything in place. With
// more, a child refused in a later batch (busy, or its inputs to adopt)
// leaves the intents of the batches before it committed: the follow and
// those children are being deleted, are fenced as such, and keep their rows
// and files until a deletion with children is run again and completes. A
// child referenced by another follow or of another network is refused
// before any batch.
func (s *Store) DeleteDatasetWithChildren(ctx context.Context, network, id int64, confirm string) (DatasetDeletion, error) {
	return s.deleteDataset(ctx, network, id, confirm, true)
}

// deletionBatch is the number of child datasets whose locks one deletion
// transaction takes and whose intents it commits, and at most the number
// whose rows one transaction removes. The server's lock table, which all
// sessions share, is sized by max_locks_per_transaction × max_connections
// (and the server's other processes).
var deletionBatch = 1000

// deletionTarget is a dataset to delete: the one asked for (parent 0) or a
// child of the follow parent.
type deletionTarget struct {
	id, network, parent int64
	name                string
	intent              bool // its deletion intent is committed
	n                   inputs.Namespace
	managed             bool
	files, size         int64
}

func (s *Store) deleteDataset(ctx context.Context, network, id int64, confirm string, children bool) (DatasetDeletion, error) {
	release, e := s.datasetLease(ctx, id, false, true)
	if e != nil {
		return DatasetDeletion{}, e
	}
	defer release()
	root := deletionTarget{id: id, network: network}
	prior, e := s.DatasetDeletion(ctx, network, id)
	switch {
	case e == nil:
		if prior.Name != confirm {
			return prior, ErrDatasetConfirm
		}
		if prior.Status == "deleted" {
			return prior, nil
		}
		root.name, root.intent = prior.Name, true
	case !errors.Is(e, ErrNotFound):
		return DatasetDeletion{}, e
	default:
		e = s.pool.QueryRow(ctx, `SELECT name FROM datasets WHERE id=$1 AND network_id=$2`, id, network).Scan(&root.name)
		if errors.Is(e, pgx.ErrNoRows) {
			return DatasetDeletion{}, ErrNotFound
		}
		if e != nil {
			return DatasetDeletion{}, e
		}
		if root.name != confirm {
			return DatasetDeletion{}, ErrDatasetConfirm
		}
	}
	kids, e := s.followChildren(ctx, id)
	if e != nil {
		return DatasetDeletion{}, e
	}
	var fresh []deletionTarget
	for _, k := range kids {
		// A child whose intent a deletion with children committed is
		// finished with its follow.
		if k.intent {
			continue
		}
		if !children {
			return DatasetDeletion{}, ErrDatasetChildren
		}
		fresh = append(fresh, k)
	}
	if e = s.childrenReferenced(ctx, id, fresh); e != nil {
		return DatasetDeletion{}, e
	}
	owner, e := s.StorageOwner(ctx)
	if e != nil {
		return DatasetDeletion{}, e
	}
	committed, marked := root.intent, len(kids)-len(fresh)
	for {
		var batch []deletionTarget
		if !root.intent {
			batch, root.intent = append(batch, root), true
		}
		n := min(len(fresh), deletionBatch)
		batch, fresh = append(batch, fresh[:n]...), fresh[n:]
		if len(batch) == 0 {
			break
		}
		if e = s.commitDeletionIntents(ctx, owner, batch); e != nil {
			if committed {
				return DatasetDeletion{}, fmt.Errorf("store: %d of %d child datasets are marked for deletion with their follow; delete it with its children again to finish: %w", marked, len(kids), e)
			}
			return DatasetDeletion{}, e
		}
		committed, marked = true, marked+n
	}
	d, e := s.DatasetDeletion(ctx, network, id)
	if e != nil {
		return DatasetDeletion{}, e
	}
	return s.finishDatasetDeletion(ctx, d, owner)
}

// childrenReferenced refuses, before any intent commits, the children
// that deletionIntent refuses as referenced: a child that a batch of
// another follow references, or of another network than its follow.
func (s *Store) childrenReferenced(ctx context.Context, follow int64, kids []deletionTarget) error {
	if len(kids) == 0 {
		return nil
	}
	ids := make([]int64, len(kids))
	for i, k := range kids {
		ids[i] = k.id
	}
	var referenced bool
	e := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM follow_batches WHERE dataset_id<>$1 AND (headers_dataset=ANY($2) OR observations_dataset=ANY($2)))
   OR EXISTS(SELECT 1 FROM datasets WHERE id=ANY($2) AND network_id IS DISTINCT FROM (SELECT network_id FROM datasets WHERE id=$1))`, follow, ids).Scan(&referenced)
	if e == nil && referenced {
		e = ErrDatasetReferenced
	}
	return e
}

// commitDeletionIntents checks the datasets of a batch and commits their
// deletion intents in one transaction. It first takes the lock of each
// child in the batch, a transaction lock that the commit releases; a child
// whose lock another session holds is ErrDatasetBusy, and the batch commits
// nothing. Every use of a dataset takes its lock before it checks for an
// intent (datasetLease, beginDatasetLease), so no use holds a child while
// its intent commits, and a use that begins after it is refused. The
// namespace is read under the lock: an adoption changes it under the lock.
func (s *Store) commitDeletionIntents(ctx context.Context, owner string, batch []deletionTarget) error {
	var kids []int64
	for _, t := range batch {
		if t.parent != 0 {
			kids = append(kids, t.id)
		}
	}
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if len(kids) > 0 {
			var locked bool
			if e := tx.QueryRow(ctx, `SELECT bool_and(pg_try_advisory_xact_lock(hashtextextended('wbft-analyzer:range:'||current_schema()||':'||id::text,0))) FROM unnest($1::bigint[]) AS id`, kids).Scan(&locked); e != nil {
				return fmt.Errorf("store: locking %d child datasets: %w", len(kids), e)
			}
			if !locked {
				return ErrDatasetBusy
			}
		}
		for _, t := range batch {
			e := tx.QueryRow(ctx, `SELECT root,token,owner FROM dataset_storage WHERE dataset_id=$1`, t.id).Scan(&t.n.Root, &t.n.Token, &t.n.Owner)
			t.managed = e == nil
			if e != nil && !errors.Is(e, pgx.ErrNoRows) {
				return e
			}
			if t.managed {
				if owner != t.n.Owner {
					return inputs.ErrOwnership
				}
				if t.files, t.size, e = t.n.Inspect(); e != nil {
					return e
				}
			}
			if e = deletionIntent(ctx, tx, t); e != nil {
				return e
			}
		}
		return nil
	})
}

// followChildren returns the child datasets of a follow dataset: the
// header and observation captures its batches reference.
func (s *Store) followChildren(ctx context.Context, id int64) ([]deletionTarget, error) {
	rows, e := s.pool.Query(ctx, `SELECT d.id,COALESCE(d.network_id,0),d.name,EXISTS(SELECT 1 FROM dataset_deletions x WHERE x.dataset_id=d.id)
 FROM datasets d WHERE d.id IN (SELECT headers_dataset FROM follow_batches WHERE dataset_id=$1 UNION SELECT observations_dataset FROM follow_batches WHERE dataset_id=$1)
 ORDER BY d.id`, id)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (deletionTarget, error) {
		t := deletionTarget{parent: id}
		e := r.Scan(&t.id, &t.network, &t.name, &t.intent)
		return t, e
	})
}

// deletionIntent checks that a dataset can be deleted, cancels its queued
// jobs, and commits its deletion intent. A child of a follow may be
// referenced by that follow's batches only.
func deletionIntent(ctx context.Context, tx pgx.Tx, t deletionTarget) error {
	id, network := t.id, t.network
	if t.parent != 0 {
		var parentNetwork *int64
		if e := tx.QueryRow(ctx, `SELECT network_id FROM datasets WHERE id=$1`, t.parent).Scan(&parentNetwork); e != nil {
			return e
		}
		if parentNetwork == nil || *parentNetwork != network {
			return ErrDatasetReferenced
		}
	}
	var activeExperiment bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM scenario_jobs WHERE dataset_id=$1 AND status='running') OR EXISTS(SELECT 1 FROM scenario_runs WHERE dataset_id=$1 AND status='running') OR EXISTS(SELECT 1 FROM whatif_runs WHERE dataset_id=$1 AND status='running') OR EXISTS(SELECT 1 FROM whatif_jobs WHERE dataset_id=$1 AND status='running')`, id).Scan(&activeExperiment); err != nil {
		return err
	}
	if activeExperiment {
		return ErrDatasetBusy
	}
	var dependency, adopting bool
	if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM follow_batches WHERE (headers_dataset=$1 OR observations_dataset=$1) AND dataset_id<>$2),EXISTS(SELECT 1 FROM dataset_storage_adoptions WHERE dataset_id=$1)`, id, t.parent).Scan(&dependency, &adopting); e != nil {
		return e
	}
	if dependency {
		return ErrDatasetReferenced
	}
	if adopting {
		return ErrDatasetBusy
	}
	rows, e := tx.Query(ctx, `SELECT status FROM reexec_jobs WHERE dataset_id=$1 FOR UPDATE`, id)
	if e != nil {
		return e
	}
	for rows.Next() {
		var status string
		if e = rows.Scan(&status); e != nil {
			rows.Close()
			return e
		}
		if status == "running" {
			rows.Close()
			return ErrDatasetBusy
		}
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return e
	}
	refs, e := tx.Query(ctx, `SELECT path,sha256 FROM input_files WHERE dataset_id=$1 UNION ALL SELECT chain_path,COALESCE(summary->>'chain_sha256','') FROM reexec_runs WHERE dataset_id=$1 UNION ALL SELECT chain_path,chain_sha256 FROM whatif_runs WHERE dataset_id=$1`, id)
	if e != nil {
		return e
	}
	for refs.Next() {
		var path, sha string
		if e = refs.Scan(&path, &sha); e != nil {
			refs.Close()
			return e
		}
		if !t.managed || !ownedPath(t.n, path, sha) {
			refs.Close()
			return ErrUnmanagedInputs
		}
	}
	e = refs.Err()
	refs.Close()
	if e != nil {
		return e
	}
	sources, e := tx.Query(ctx, `SELECT `+scenarioSourceColumns+` FROM scenario_sources WHERE dataset_id=$1`, id)
	if e != nil {
		return e
	}
	retained, e := collect(sources, func(r pgx.CollectableRow) (ScenarioSource, error) { return scanScenarioSource(r) })
	if e != nil {
		return e
	}
	for _, source := range retained {
		for _, ref := range source.Snapshot.Objects() {
			if !t.managed || !ownedPath(t.n, ref.Path, ref.SHA256) {
				return ErrUnmanagedInputs
			}
		}
	}
	if _, e = tx.Exec(ctx, `UPDATE reexec_jobs SET status='cancelled',issue='dataset_deleted',finished_at=now() WHERE dataset_id=$1 AND status='queued'`, id); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `UPDATE whatif_jobs SET status='cancelled',issue='dataset_deleted',finished_at=now() WHERE dataset_id=$1 AND status='queued'`, id); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `UPDATE scenario_jobs SET status='cancelled',issue='dataset_deleted',finished_at=now() WHERE dataset_id=$1 AND status='queued'`, id); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, `UPDATE datasets SET status='deleting',updated_at=now() WHERE id=$1 AND network_id=$2`, id, network); e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO dataset_deletions(dataset_id,network_id,name,status,root,token,owner,files,bytes) VALUES($1,$2,$3,'deleting',$4,$5,$6,$7,$8)`, id, network, t.name, t.n.Root, t.n.Token, t.n.Owner, t.files, t.size)
	return e
}

// finishDatasetDeletion cleans the owned namespaces of a dataset whose
// deletion intent is committed, and of the follow children deleted with
// it, and removes their rows. The children go first, by the batches of the
// follow that reference them (ON DELETE RESTRICT): at most deletionBatch/2
// batches of the follow and the children only they reference in each
// transaction, so that a child leaves the follow with its rows and a
// deletion run again finds every child left. The follow goes last.
func (s *Store) finishDatasetDeletion(ctx context.Context, d DatasetDeletion, owner string) (DatasetDeletion, error) {
	for {
		rows, e := s.pool.Query(ctx, `SELECT from_index::text,headers_dataset,observations_dataset FROM follow_batches WHERE dataset_id=$1 ORDER BY from_index LIMIT $2`, d.Dataset, max(deletionBatch/2, 1))
		if e != nil {
			return d, e
		}
		var batches []string
		var kids []int64
		for rows.Next() {
			var from string
			var headers, observations int64
			if e = rows.Scan(&from, &headers, &observations); e != nil {
				rows.Close()
				return d, e
			}
			batches, kids = append(batches, from), append(kids, headers, observations)
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return d, e
		}
		if len(batches) == 0 {
			break
		}
		slices.Sort(kids)
		kids = slices.Compact(kids)
		if e = s.cleanDeletions(ctx, owner, d.Network, kids); e != nil {
			return d, e
		}
		e = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if _, e := tx.Exec(ctx, `DELETE FROM follow_batches WHERE dataset_id=$1 AND from_index=ANY($2::numeric[])`, d.Dataset, batches); e != nil {
				return e
			}
			var gone []int64
			if e := tx.QueryRow(ctx, `SELECT COALESCE(array_agg(id),'{}') FROM unnest($1::bigint[]) AS id WHERE NOT EXISTS(SELECT 1 FROM follow_batches WHERE headers_dataset=id OR observations_dataset=id)`, kids).Scan(&gone); e != nil {
				return e
			}
			return removeDatasetRows(ctx, tx, d.Network, gone)
		})
		if e != nil {
			return d, e
		}
	}
	if e := s.cleanDeletions(ctx, owner, d.Network, []int64{d.Dataset}); e != nil {
		return d, e
	}
	e := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		return removeDatasetRows(ctx, tx, d.Network, []int64{d.Dataset})
	})
	if e != nil {
		return d, e
	}
	return s.DatasetDeletion(ctx, d.Network, d.Dataset)
}

// cleanDeletions cleans the owned namespaces recorded with the deletion
// intents of the datasets. Each must have one.
func (s *Store) cleanDeletions(ctx context.Context, owner string, network int64, ids []int64) error {
	rows, e := s.pool.Query(ctx, `SELECT root,token,owner FROM dataset_deletions WHERE dataset_id=ANY($1) AND network_id=$2 AND status='deleting'`, ids, network)
	if e != nil {
		return e
	}
	spaces, e := pgx.CollectRows(rows, func(r pgx.CollectableRow) (inputs.Namespace, error) {
		var n inputs.Namespace
		return n, r.Scan(&n.Root, &n.Token, &n.Owner)
	})
	if e != nil {
		return e
	}
	if len(spaces) != len(ids) {
		return fmt.Errorf("store: %d of %d datasets to remove have a deletion intent", len(spaces), len(ids))
	}
	for _, n := range spaces {
		if n.Token == "" {
			continue
		}
		if owner != n.Owner {
			return inputs.ErrOwnership
		}
		if e = n.Clean(ctx); e != nil {
			return e
		}
	}
	return nil
}

// removeDatasetRows removes the rows of datasets being deleted, whose
// namespaces are clean, and records their deletions done.
func removeDatasetRows(ctx context.Context, tx pgx.Tx, network int64, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	for _, table := range []string{"governance_transition_witnesses", "governance_execution_witnesses", "governance_state_witnesses", "scenario_jobs", "scenario_runs", "scenario_sources", "reexec_jobs", "reexec_runs", "whatif_jobs", "whatif_runs", "dataset_storage"} {
		if _, e := tx.Exec(ctx, `DELETE FROM `+table+` WHERE dataset_id=ANY($1)`, ids); e != nil {
			return e
		}
	}
	if _, e := tx.Exec(ctx, `DELETE FROM datasets WHERE id=ANY($1) AND network_id=$2 AND status='deleting'`, ids, network); e != nil {
		return e
	}
	_, e := tx.Exec(ctx, `UPDATE dataset_deletions SET status='deleted',finished_at=now() WHERE dataset_id=ANY($1)`, ids)
	return e
}
