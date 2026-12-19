package store

import (
	"context"
	"errors"
	"fmt"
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
// dataset deleted alone; the deletion intents commit in one transaction,
// and the rows of the follow and its children go in one transaction. A
// child that cannot be deleted leaves everything in place. The children's
// locks are held on one session for the duration, so a follow with more
// children than the server's lock table holds fails before anything is
// deleted.
func (s *Store) DeleteDatasetWithChildren(ctx context.Context, network, id int64, confirm string) (DatasetDeletion, error) {
	return s.deleteDataset(ctx, network, id, confirm, true)
}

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
	for _, k := range kids {
		// A child whose intent a deletion with children committed is
		// finished with its follow.
		if !k.intent && !children {
			return DatasetDeletion{}, ErrDatasetChildren
		}
	}
	if len(kids) > 0 {
		unlock, e := s.lockDatasets(ctx, kids)
		if e != nil {
			return DatasetDeletion{}, e
		}
		defer unlock()
	}
	targets := append([]deletionTarget{root}, kids...)
	var fresh []*deletionTarget
	for i := range targets {
		if targets[i].intent {
			continue
		}
		t := &targets[i]
		n, e := s.inputNamespace(ctx, t.id)
		t.n, t.managed = n, e == nil
		if e != nil && !errors.Is(e, ErrNotFound) {
			return DatasetDeletion{}, e
		}
		if t.managed {
			owner, err := s.StorageOwner(ctx)
			if err != nil {
				return DatasetDeletion{}, err
			}
			if owner != t.n.Owner {
				return DatasetDeletion{}, inputs.ErrOwnership
			}
			if t.files, t.size, e = t.n.Inspect(); e != nil {
				return DatasetDeletion{}, e
			}
		}
		fresh = append(fresh, t)
	}
	if len(fresh) > 0 {
		e = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			for _, t := range fresh {
				if e := deletionIntent(ctx, tx, *t); e != nil {
					return e
				}
			}
			return nil
		})
		if e != nil {
			return DatasetDeletion{}, e
		}
	}
	ds := make([]DatasetDeletion, len(targets))
	for i, t := range targets {
		if ds[i], e = s.DatasetDeletion(ctx, t.network, t.id); e != nil {
			return DatasetDeletion{}, e
		}
	}
	return s.finishDatasetDeletion(ctx, ds[0], ds[1:]...)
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

// lockDatasets fences the datasets against imports and replays as
// datasetLease does, holding all their locks on one session until the
// returned function runs. A dataset in use is ErrDatasetBusy.
func (s *Store) lockDatasets(ctx context.Context, ts []deletionTarget) (func(), error) {
	ids := make([]int64, len(ts))
	for i, t := range ts {
		ids[i] = t.id
	}
	conn, e := pgx.ConnectConfig(ctx, s.pool.Config().ConnConfig.Copy())
	if e != nil {
		return nil, e
	}
	unlock := func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		// As in datasetLease: wait for the server to release the locks.
		_, _ = conn.Exec(cleanup, `SELECT pg_advisory_unlock_all()`)
		_ = conn.Close(cleanup)
	}
	var locked bool
	e = conn.QueryRow(ctx, `SELECT bool_and(pg_try_advisory_lock(hashtextextended('wbft-analyzer:range:'||current_schema()||':'||id::text,0))) FROM unnest($1::bigint[]) AS id`, ids).Scan(&locked)
	if e != nil || !locked {
		unlock()
		if e != nil {
			return nil, fmt.Errorf("store: locking %d child datasets: %w", len(ids), e)
		}
		return nil, ErrDatasetBusy
	}
	return unlock, nil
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
// it, then removes their rows in one transaction: the follow first, whose
// batches go with it, then the children they referenced.
func (s *Store) finishDatasetDeletion(ctx context.Context, d DatasetDeletion, children ...DatasetDeletion) (DatasetDeletion, error) {
	all := append([]DatasetDeletion{d}, children...)
	ids := make([]int64, len(all))
	for i, x := range all {
		ids[i] = x.Dataset
		var n inputs.Namespace
		e := s.pool.QueryRow(ctx, `SELECT root,token,owner FROM dataset_deletions WHERE dataset_id=$1 AND network_id=$2 AND status='deleting'`, x.Dataset, x.Network).Scan(&n.Root, &n.Token, &n.Owner)
		if e != nil {
			return d, e
		}
		if n.Token != "" {
			owner, err := s.StorageOwner(ctx)
			if err != nil {
				return d, err
			}
			if owner != n.Owner {
				return d, inputs.ErrOwnership
			}
			if e = n.Clean(ctx); e != nil {
				return d, e
			}
		}
	}
	e := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		for _, table := range []string{"governance_transition_witnesses", "governance_execution_witnesses", "governance_state_witnesses", "scenario_jobs", "scenario_runs", "scenario_sources", "reexec_jobs", "reexec_runs", "whatif_jobs", "whatif_runs", "dataset_storage"} {
			if _, e := tx.Exec(ctx, `DELETE FROM `+table+` WHERE dataset_id=ANY($1)`, ids); e != nil {
				return e
			}
		}
		// Children are deleted after the follow: its batches reference them
		// (ON DELETE RESTRICT, checked row by row) until they go with it.
		for _, x := range all {
			if _, e := tx.Exec(ctx, `DELETE FROM datasets WHERE id=$1 AND network_id=$2 AND status='deleting'`, x.Dataset, x.Network); e != nil {
				return e
			}
		}
		_, e := tx.Exec(ctx, `UPDATE dataset_deletions SET status='deleted',finished_at=now() WHERE dataset_id=ANY($1)`, ids)
		return e
	})
	if e != nil {
		return d, e
	}
	return s.DatasetDeletion(ctx, d.Network, d.Dataset)
}
