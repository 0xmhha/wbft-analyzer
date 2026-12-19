package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/messages"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// longFollow is a complete follow dataset with the given number of
// committed batches, each with a header and an observation child, as a
// long follow leaves them (two children per batch).
func longFollow(t *testing.T, s *Store, name string, batches int) Dataset {
	t.Helper()
	ctx := context.Background()
	follow, release, err := s.BeginFollow(ctx, NetworkKey{ChainID: "7", GenesisHash: "genesis", Name: "export"}, name, json.RawMessage(`{}`), 1, "parent")
	if err != nil {
		t.Fatal(err)
	}
	release()
	if err = s.StopFollow(ctx, follow.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.pool.Exec(ctx, `WITH kids AS (
 INSERT INTO datasets(network_id,name,kind,visibility,status)
 SELECT $2, $3||'-'||b||'-'||k, CASE k WHEN 'headers' THEN 'range' ELSE 'observations' END, 'public', 'complete'
 FROM generate_series(1,$4::int) b, unnest(ARRAY['headers','observations']) k
 RETURNING id, name)
INSERT INTO follow_batches(dataset_id,from_index,to_index,headers_dataset,observations_dataset)
SELECT $1, b, b, h.id, o.id FROM generate_series(1,$4::int) b
 JOIN kids h ON h.name=$3||'-'||b||'-headers' JOIN kids o ON o.name=$3||'-'||b||'-observations'`, follow.ID, follow.NetworkID, name, batches); err != nil {
		t.Fatal(err)
	}
	return follow
}

// TestExportLongFollow: a follow of 5,000 batches has 10,001 datasets in
// its closure, and its export failed on the closure limit of 10,000.
func TestExportLongFollow(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	follow := longFollow(t, s, "long", 5000)
	m, err := s.ExportDataset(ctx, follow.Name, filepath.Join(t.TempDir(), "long"), "public")
	if err != nil {
		t.Fatalf("export of a follow of 5000 batches: %v", err)
	}
	if len(m.Datasets) != 10001 {
		t.Fatalf("%d datasets exported, want 10001", len(m.Datasets))
	}
}

// TestExportFencesFollowChildren: an export of a follow locks the follow
// but not its children, and what it reads still cannot change. While the
// export reads its snapshot (held here at the heights table), a child
// cannot be deleted, neither by DeleteDataset nor by SQL; the follow can be
// neither deleted nor followed; and a write to a child under the child's
// own lock commits but is not in the bundle.
func TestExportFencesFollowChildren(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	dsn := s.pool.Config().ConnString()
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	follow, headers, observations, file := followWithChildren(t, s, "follow")
	if err := s.StopFollow(ctx, follow.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE datasets SET status='complete' WHERE id=$1`, observations.ID); err != nil {
		t.Fatal(err)
	}
	blocker, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Close(context.Background()) }()
	hold, err := blocker.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hold.Rollback(context.Background()) }()
	var pid uint32
	if err = hold.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err = hold.Exec(ctx, `LOCK TABLE heights IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	type result struct {
		m   ExportManifest
		err error
	}
	done := make(chan result, 1)
	out := filepath.Join(t.TempDir(), "bundle")
	go func() {
		m, err := s.ExportDataset(ctx, follow.Name, out, "public")
		done <- result{m, err}
	}()
	waitBlocked(t, s, pid)

	// Deleters: the children are referenced by the follow's batches, the
	// follow is held by the export.
	if _, err = s.DeleteDataset(ctx, headers.NetworkID, headers.ID, headers.Name); !errors.Is(err, ErrDatasetReferenced) {
		t.Fatalf("delete a child: %v", err)
	}
	other, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close(context.Background()) }()
	var pgErr *pgconn.PgError
	if _, err = other.Exec(ctx, `DELETE FROM datasets WHERE id=$1`, observations.ID); !errors.As(err, &pgErr) || pgErr.Code != "23503" {
		t.Fatalf("delete a child by SQL: %v", err)
	}
	if _, err = s.DeleteDatasetWithChildren(ctx, follow.NetworkID, follow.ID, follow.Name); !errors.Is(err, ErrDatasetBusy) {
		t.Fatalf("delete the follow: %v", err)
	}
	key := NetworkKey{ChainID: "8", GenesisHash: "0x" + strings.Repeat("a", 64)}
	if _, _, err = s.BeginFollow(ctx, key, follow.Name, json.RawMessage(`{}`), 1, "parent"); !errors.Is(err, ErrDatasetImporting) {
		t.Fatalf("follow again: %v", err)
	}
	// A writer: the export does not hold the child, so its own lock is
	// free; what it writes commits after the export's snapshot.
	child, release, err := s.BeginMessages(ctx, key, observations.Name, json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("take the child: %v", err)
	}
	late := messages.Summary{ID: "late", Kind: "journal", Node: "node", SHA256: strings.Repeat("c", 64)}
	if err = s.PutMessageInput(ctx, child.ID, late); err != nil {
		t.Fatal(err)
	}
	release()

	if err = hold.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	r := <-done
	if r.err != nil {
		t.Fatalf("export: %v", r.err)
	}
	if len(r.m.Datasets) != 3 || len(r.m.Objects) != 1 {
		t.Fatalf("bundle: datasets %v, objects %+v", r.m.Datasets, r.m.Objects)
	}
	for _, row := range exportRows(t, out, "message_inputs") {
		if string(row["input_id"]) == `"late"` {
			t.Fatal("the bundle has the input written after its snapshot")
		}
	}
	for _, row := range exportRows(t, out, "datasets") {
		if string(row["status"]) != `"complete"` && string(row["name"]) != `"follow"` {
			t.Fatalf("the bundle has a child as it was after its snapshot: %s", row["status"])
		}
	}
	assertBundleDigests(t, out, r.m)
	if n := datasetCount(t, s, follow.ID, headers.ID, observations.ID); n != 3 {
		t.Fatalf("%d of 3 datasets left", n)
	}
	if _, err = os.Stat(file); err != nil {
		t.Fatal(err)
	}
}

// TestExportLockLimit: the limit counts the datasets an export locks, not
// the children of a follow, which it does not lock.
func TestExportLockLimit(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	defer func(v int) { exportLockLimit = v }(exportLockLimit)
	exportLockLimit = 1
	follow := longFollow(t, s, "short", 3)
	if m, err := s.ExportDataset(ctx, follow.Name, filepath.Join(t.TempDir(), "follow"), "public"); err != nil || len(m.Datasets) != 7 {
		t.Fatalf("follow of 3 batches, 1 lock: %+v %v", m.Datasets, err)
	}
	a, ra := exportReady(t, s, "root")
	ra()
	b, rb := exportReady(t, s, "dependency")
	rb()
	if _, err := s.pool.Exec(ctx, `INSERT INTO message_pair_dependencies(dataset_id,source_id,progress,status,metadata) VALUES($1,$2,0,'complete','{}')`, a.ID, b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ExportDataset(ctx, a.Name, filepath.Join(t.TempDir(), "pair"), "public"); err == nil || !strings.Contains(err.Error(), "more than 1 datasets to lock") {
		t.Fatalf("two datasets to lock: %v", err)
	}
}
