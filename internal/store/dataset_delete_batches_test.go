package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// lockTableCapacity counts, by the hundred, the advisory locks that one
// session of the store's server holds before the shared lock table is
// full ("out of shared memory"). The table is sized by
// max_locks_per_transaction and the number of server processes, and the
// server lends it spare shared memory, so it is measured rather than
// computed.
func lockTableCapacity(t *testing.T, s *Store) int {
	t.Helper()
	ctx := context.Background()
	conn, e := pgx.ConnectConfig(ctx, s.pool.Config().ConnConfig.Copy())
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = conn.Close(ctx) }()
	held := 0
	for ; ; held += 100 {
		if held > 100000 {
			t.Fatalf("the server's lock table holds more than %d locks", held)
		}
		// Keys of two int4 never meet a dataset's lock, a bigint key.
		_, e = conn.Exec(ctx, `SELECT pg_advisory_lock(2026,k) FROM generate_series($1::int,$1::int+99) AS k`, held)
		var pg *pgconn.PgError
		if errors.As(e, &pg) && pg.Code == "53200" {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	// Session locks outlive the failed statement.
	if _, e = conn.Exec(ctx, `SELECT pg_advisory_unlock_all()`); e != nil {
		t.Fatal(e)
	}
	return held
}

// followWithBatches is a follow dataset of network key with batches
// committed batches, each referencing a header capture and an observation
// capture that hold no inputs.
func followWithBatches(t *testing.T, s *Store, name string, batches int) Dataset {
	t.Helper()
	ctx := context.Background()
	follow, release, e := s.BeginFollow(ctx, NetworkKey{ChainID: "8", GenesisHash: "0x" + strings.Repeat("a", 64)}, name, json.RawMessage(`{}`), 1, "parent")
	if e != nil {
		t.Fatal(e)
	}
	release()
	if _, e = s.pool.Exec(ctx, `INSERT INTO datasets(network_id,name,kind,visibility,status)
 SELECT $1,$2||'-'||i||'-'||k,k,(SELECT visibility FROM datasets WHERE id=$3),'complete' FROM generate_series(1,$4::int) AS i,unnest(ARRAY['range','observations']) AS k`,
		follow.NetworkID, name, follow.ID, batches); e != nil {
		t.Fatal(e)
	}
	if _, e = s.pool.Exec(ctx, `INSERT INTO follow_batches(dataset_id,from_index,to_index,headers_dataset,observations_dataset)
 SELECT $1,i,i,h.id,o.id FROM generate_series(1,$3::int) AS i JOIN datasets h ON h.name=$2||'-'||i||'-range' JOIN datasets o ON o.name=$2||'-'||i||'-observations'`,
		follow.ID, name, batches); e != nil {
		t.Fatal(e)
	}
	return follow
}

// TestFollowDeletionWithMoreChildrenThanLockTable deletes a follow with more
// child datasets than the server's lock table holds. Holding every child's
// lock on one session failed with "out of shared memory" and deleted
// nothing. It runs on a server with a small lock table
// (WBFT_ANALYZER_TEST_SMALL_LOCKS_DSN; CI's has max_locks_per_transaction=10),
// so that the follow is small.
func TestFollowDeletionWithMoreChildrenThanLockTable(t *testing.T) {
	s, _ := testStoreOn(t, "WBFT_ANALYZER_TEST_SMALL_LOCKS_DSN")
	ctx := context.Background()
	if _, e := s.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	capacity := lockTableCapacity(t, s)
	if capacity > 20000 {
		t.Fatalf("the lock table holds %d locks; the test needs a small one", capacity)
	}
	batches := capacity*5/8 + 1
	follow := followWithBatches(t, s, "follow", batches)
	t.Logf("lock table: %d locks; follow: %d batches, %d children", capacity, batches, 2*batches)
	got, e := s.DeleteDatasetWithChildren(ctx, follow.NetworkID, follow.ID, follow.Name)
	if e != nil || got.Status != "deleted" {
		t.Fatalf("delete a follow with %d children (lock table %d): %+v %v", 2*batches, capacity, got, e)
	}
	var datasets, deleted, refs int
	if e = s.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM datasets WHERE network_id=$1),(SELECT count(*) FROM dataset_deletions WHERE status='deleted'),(SELECT count(*) FROM follow_batches)`, follow.NetworkID).Scan(&datasets, &deleted, &refs); e != nil {
		t.Fatal(e)
	}
	if datasets != 0 || deleted != 2*batches+1 || refs != 0 {
		t.Fatalf("after the deletion: %d datasets and %d batches left, %d deletions recorded, want 0, 0 and %d", datasets, refs, deleted, 2*batches+1)
	}
}

// followWithOwnedChildren is a follow dataset with batches committed
// batches whose two children each hold an owned input file under root,
// and the children in ID order with their files.
func followWithOwnedChildren(t *testing.T, s *Store, name, root string, batches int) (Dataset, []Dataset, []string) {
	t.Helper()
	ctx := context.Background()
	follow, release, e := s.BeginFollow(ctx, NetworkKey{ChainID: "8", GenesisHash: "0x" + strings.Repeat("a", 64)}, name, json.RawMessage(`{}`), 1, "parent")
	if e != nil {
		t.Fatal(e)
	}
	release()
	var kids []Dataset
	var files []string
	for i := 1; i <= batches; i++ {
		headers, _, hf := ownedDataset(t, s, fmt.Sprintf("%s-%d-headers", name, i), root)
		observations, _, of := ownedDataset(t, s, fmt.Sprintf("%s-%d-observations", name, i), root)
		if _, e = s.pool.Exec(ctx, `INSERT INTO follow_batches(dataset_id,from_index,to_index,headers_dataset,observations_dataset) VALUES($1,$2,$2,$3,$4)`, follow.ID, i, headers.ID, observations.ID); e != nil {
			t.Fatal(e)
		}
		kids, files = append(kids, headers, observations), append(files, hf.Path, of.Path)
	}
	return follow, kids, files
}

// errChildGone is an import by the name of a child that found the child
// deleted and began a new dataset of that name.
var errChildGone = errors.New("the child is deleted")

// TestFollowDeletionInBatchesFencesChildUses deletes a follow with its
// children in batches of two, while a child of the last batch is used by
// each of the three uses that lock the child but not its follow: a replay's
// read lease, an import into the child by its name, and an adoption of its
// inputs. The child's lock is taken before any check of its deletion, so:
//   - a deletion while the use holds the child is busy, after committing the
//     intents of the batches before; their children keep their files, and a
//     use of one of them is refused as being deleted;
//   - then, uses and the deletion repeated concurrently: while a use holds
//     the child, its file is there (and the import writes its row), the
//     deletion completes when the uses let go, a use after its intent is
//     refused, and no file is left behind.
//
// Without the children's locks (the follow's lock only), the deletion went
// ahead while each of the three held the child.
func TestFollowDeletionInBatchesFencesChildUses(t *testing.T) {
	key := NetworkKey{ChainID: "8", GenesisHash: "0x" + strings.Repeat("a", 64)}
	uses := []struct {
		name string
		// hold holds the child until release; use uses it once and
		// returns, holding it meanwhile.
		hold func(*Store, Dataset) (func(), error)
		use  func(*Store, Dataset, string) error
	}{
		{"read lease", func(s *Store, d Dataset) (func(), error) {
			return s.DatasetReadLease(context.Background(), d.ID)
		}, nil},
		{"import by name", func(s *Store, d Dataset) (func(), error) {
			ctx := context.Background()
			got, release, e := s.BeginMessages(ctx, key, d.Name, json.RawMessage(`{}`))
			if e != nil {
				return nil, e
			}
			if got.ID != d.ID {
				release()
				return nil, errChildGone
			}
			// The import writes the child's rows.
			if tag, e := s.pool.Exec(ctx, `UPDATE datasets SET progress=progress+1 WHERE id=$1`, d.ID); e != nil || tag.RowsAffected() != 1 {
				release()
				return nil, fmt.Errorf("the import wrote %d rows of its child: %v", tag.RowsAffected(), e)
			}
			return release, nil
		}, nil},
		// AdoptDatasetInputs holds the child's lease (datasetLease, not
		// shared) while it verifies, copies and rebinds the inputs: a
		// file removed meanwhile is inputs.ErrOwnership.
		{"input adoption", func(s *Store, d Dataset) (func(), error) {
			return s.datasetLease(context.Background(), d.ID, false, false)
		}, func(s *Store, d Dataset, root string) error {
			return s.AdoptDatasetInputs(context.Background(), d.NetworkID, d.ID, root)
		}},
	}
	for _, u := range uses {
		t.Run(u.name, func(t *testing.T) {
			s, _ := testStore(t)
			ctx := context.Background()
			if _, e := s.Migrate(ctx); e != nil {
				t.Fatal(e)
			}
			defer func(n int) { deletionBatch = n }(deletionBatch)
			deletionBatch = 2
			root := t.TempDir()
			follow, kids, files := followWithOwnedChildren(t, s, "follow", root, 3)
			child, file := kids[5], files[5]
			// use uses the child once: a hold checks the child's file
			// while it holds the child, an adoption checks it itself.
			use := func() error {
				if u.use != nil {
					return u.use(s, child, root)
				}
				release, e := u.hold(s, child)
				if e != nil {
					return e
				}
				defer release()
				// A use holds the child longer than a new session takes
				// to open.
				for range 10 {
					if _, e = os.Stat(file); e != nil {
						return fmt.Errorf("the child's file while it is used: %w", e)
					}
					time.Sleep(time.Millisecond)
				}
				return nil
			}

			release, e := u.hold(s, child)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = s.DeleteDatasetWithChildren(ctx, follow.NetworkID, follow.ID, follow.Name); !errors.Is(e, ErrDatasetBusy) {
				t.Fatalf("delete while the last batch's child is used: %v, want ErrDatasetBusy", e)
			}
			var marked []int64
			rows, e := s.pool.Query(ctx, `SELECT dataset_id FROM dataset_deletions WHERE status='deleting' ORDER BY dataset_id`)
			if e != nil {
				t.Fatal(e)
			}
			if marked, e = pgx.CollectRows(rows, pgx.RowTo[int64]); e != nil {
				t.Fatal(e)
			}
			if want := []int64{follow.ID, kids[0].ID, kids[1].ID, kids[2].ID, kids[3].ID}; !slices.Equal(marked, want) {
				t.Fatalf("intents after a busy last batch: %v, want the follow and the first two batches %v", marked, want)
			}
			for i, f := range files {
				if _, e = os.Stat(f); e != nil {
					t.Fatalf("child %d's file after a busy deletion: %v", i, e)
				}
			}
			for _, d := range kids[:4] {
				var e error
				if u.use != nil {
					e = u.use(s, d, root)
				} else if r, err := u.hold(s, d); err == nil {
					r()
				} else {
					e = err
				}
				if !errors.Is(e, ErrDatasetDeleting) {
					t.Fatalf("%s of child %s, marked for deletion: %v, want ErrDatasetDeleting", u.name, d.Name, e)
				}
			}
			release()

			// Four users, so that the child is seldom free at first: the
			// deletion, which starts after the first use, meets their uses
			// until they leave it room.
			const users = 4
			deadline := time.Now().Add(time.Minute)
			var wg sync.WaitGroup
			var held, refused atomic.Int64
			failures := make(chan string, users+1)
			wg.Add(users + 1)
			for range users {
				go func() {
					defer wg.Done()
					for time.Now().Before(deadline) {
						e := use()
						switch {
						case e == nil:
							held.Add(1)
						case errors.Is(e, ErrDatasetBusy), errors.Is(e, ErrDatasetImporting):
						case errors.Is(e, ErrDatasetDeleting), errors.Is(e, ErrNotFound), errors.Is(e, errChildGone):
							return
						default:
							failures <- fmt.Sprintf("%s: %v", u.name, e)
							return
						}
						if held.Load() >= 40 {
							time.Sleep(20 * time.Millisecond)
						}
					}
					failures <- "the use was not refused within a minute"
				}()
			}
			go func() {
				defer wg.Done()
				for held.Load() == 0 && time.Now().Before(deadline) {
					time.Sleep(100 * time.Microsecond)
				}
				for time.Now().Before(deadline) {
					got, e := s.DeleteDatasetWithChildren(ctx, follow.NetworkID, follow.ID, follow.Name)
					if e == nil && got.Status == "deleted" {
						return
					}
					if !errors.Is(e, ErrDatasetBusy) {
						failures <- fmt.Sprintf("delete: %+v %v", got, e)
						return
					}
					refused.Add(1)
					time.Sleep(time.Millisecond)
				}
				failures <- "the deletion did not complete within a minute"
			}()
			wg.Wait()
			close(failures)
			for f := range failures {
				t.Error(f)
			}
			t.Logf("%s: the child was used %d times while the deletion ran, which was busy %d times", u.name, held.Load(), refused.Load())
			ids := []int64{follow.ID}
			for _, d := range kids {
				ids = append(ids, d.ID)
			}
			if n := datasetCount(t, s, ids...); n != 0 {
				t.Fatalf("%d of %d datasets left", n, len(ids))
			}
			// Only the namespaces' ownership markers are left: no use
			// wrote a file that the deletion left behind.
			var left []string
			if e = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
				if err == nil && !d.IsDir() && d.Name() != ".owner.json" {
					left = append(left, path)
				}
				return err
			}); e != nil || len(left) != 0 {
				t.Fatalf("files left after the deletion: %v %v", left, e)
			}
		})
	}
}
