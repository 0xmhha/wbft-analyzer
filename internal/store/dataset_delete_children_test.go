package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

// followWithChildren is a follow dataset with one committed batch whose
// header child holds an owned input file, and the two children.
func followWithChildren(t *testing.T, s *Store, name string) (follow, headers, observations Dataset, file string) {
	t.Helper()
	ctx := context.Background()
	key := NetworkKey{ChainID: "8", GenesisHash: "0x" + strings.Repeat("a", 64)}
	follow, release, e := s.BeginFollow(ctx, key, name, json.RawMessage(`{}`), 1, "parent")
	if e != nil {
		t.Fatal(e)
	}
	release()
	headers, _, f := ownedDataset(t, s, name+"-1-1-headers", t.TempDir())
	observations, release, e = s.BeginMessages(ctx, key, name+"-observation", json.RawMessage(`{}`))
	if e != nil {
		t.Fatal(e)
	}
	release()
	if _, e = s.pool.Exec(ctx, `INSERT INTO follow_batches(dataset_id,from_index,to_index,headers_dataset,observations_dataset) VALUES($1,1,1,$2,$3)`,
		follow.ID, headers.ID, observations.ID); e != nil {
		t.Fatal(e)
	}
	return follow, headers, observations, f.Path
}

func datasetCount(t *testing.T, s *Store, ids ...int64) int {
	t.Helper()
	var n int
	if e := s.pool.QueryRow(context.Background(), `SELECT count(*) FROM datasets WHERE id=ANY($1)`, ids).Scan(&n); e != nil {
		t.Fatal(e)
	}
	return n
}

// TestFollowDeletionKeepsChildren: deleting a follow dataset removed its
// batches by cascade and left its child datasets behind, referenced by
// nothing. It is refused while the follow has children, and nothing
// changes.
func TestFollowDeletionKeepsChildren(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, e := s.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	follow, headers, observations, file := followWithChildren(t, s, "follow")
	_, e := s.DeleteDataset(ctx, follow.NetworkID, follow.ID, follow.Name)
	if e == nil {
		t.Fatalf("the follow was deleted; %d of its 2 children are left, referenced by nothing",
			datasetCount(t, s, headers.ID, observations.ID))
	}
	if !errors.Is(e, ErrDatasetChildren) {
		t.Fatalf("delete: %v, want ErrDatasetChildren", e)
	}
	if n := datasetCount(t, s, follow.ID, headers.ID, observations.ID); n != 3 {
		t.Fatalf("%d of 3 datasets left after a refused deletion", n)
	}
	if _, e = os.Stat(file); e != nil {
		t.Fatal(e)
	}
	if _, e = s.DatasetDeletion(ctx, follow.NetworkID, follow.ID); !errors.Is(e, ErrNotFound) {
		t.Fatalf("a refused deletion was recorded: %v", e)
	}
}

// TestFollowDeletionWithChildren deletes a follow with its children: the
// owned file of a child goes too, and every deletion is recorded. A child
// in use, or referenced by another follow, leaves everything in place.
func TestFollowDeletionWithChildren(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, e := s.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	follow, headers, observations, file := followWithChildren(t, s, "follow")
	// A replay reads the header child.
	release, e := s.DatasetReadLease(ctx, headers.ID)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DeleteDatasetWithChildren(ctx, follow.NetworkID, follow.ID, follow.Name); !errors.Is(e, ErrDatasetBusy) {
		t.Fatalf("delete while a child is read: %v", e)
	}
	release()
	// Another follow references the observation child.
	other, release, e := s.BeginFollow(ctx, NetworkKey{ChainID: "8", GenesisHash: "0x" + strings.Repeat("a", 64)}, "other", json.RawMessage(`{}`), 1, "parent")
	if e != nil {
		t.Fatal(e)
	}
	release()
	if _, e = s.pool.Exec(ctx, `INSERT INTO follow_batches(dataset_id,from_index,to_index,headers_dataset,observations_dataset) VALUES($1,1,1,$2,$2)`, other.ID, observations.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.DeleteDatasetWithChildren(ctx, follow.NetworkID, follow.ID, follow.Name); !errors.Is(e, ErrDatasetReferenced) {
		t.Fatalf("delete with a child of another follow: %v", e)
	}
	if n := datasetCount(t, s, follow.ID, headers.ID, observations.ID); n != 3 {
		t.Fatalf("%d of 3 datasets left after refused deletions", n)
	}
	var intents int
	if e = s.pool.QueryRow(ctx, `SELECT count(*) FROM dataset_deletions`).Scan(&intents); e != nil || intents != 0 {
		t.Fatalf("refused deletions recorded %d intents: %v", intents, e)
	}
	if _, e = s.pool.Exec(ctx, `DELETE FROM follow_batches WHERE dataset_id=$1`, other.ID); e != nil {
		t.Fatal(e)
	}
	got, e := s.DeleteDatasetWithChildren(ctx, follow.NetworkID, follow.ID, follow.Name)
	if e != nil || got.Status != "deleted" {
		t.Fatalf("delete with children: %+v %v", got, e)
	}
	if n := datasetCount(t, s, follow.ID, headers.ID, observations.ID); n != 0 {
		t.Fatalf("%d of 3 datasets left", n)
	}
	if _, e = os.Stat(file); !errors.Is(e, os.ErrNotExist) {
		t.Fatalf("the child's owned file: %v", e)
	}
	for _, d := range []Dataset{headers, observations} {
		if x, e := s.DatasetDeletion(ctx, d.NetworkID, d.ID); e != nil || x.Status != "deleted" {
			t.Fatalf("deletion of %s: %+v %v", d.Name, x, e)
		}
	}
}

// TestFollowDeletionWithChildrenResumes: a deletion with children
// interrupted after its intents committed is finished by deleting the
// follow again, with or without children asked for; a child without an
// intent still needs them asked for.
func TestFollowDeletionWithChildrenResumes(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, e := s.Migrate(ctx); e != nil {
		t.Fatal(e)
	}
	follow, headers, observations, _ := followWithChildren(t, s, "follow")
	// Intents for the follow and the observation child only, as an older
	// deletion of the follow alone and a crash would leave.
	for _, d := range []Dataset{follow, observations} {
		if _, e := s.pool.Exec(ctx, `INSERT INTO dataset_deletions(dataset_id,network_id,name,status,files,bytes) VALUES($1,$2,$3,'deleting',0,0)`, d.ID, d.NetworkID, d.Name); e != nil {
			t.Fatal(e)
		}
		if _, e := s.pool.Exec(ctx, `UPDATE datasets SET status='deleting' WHERE id=$1`, d.ID); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := s.DeleteDataset(ctx, follow.NetworkID, follow.ID, follow.Name); !errors.Is(e, ErrDatasetChildren) {
		t.Fatalf("resume with a child without intent: %v", e)
	}
	if got, e := s.DeleteDatasetWithChildren(ctx, follow.NetworkID, follow.ID, follow.Name); e != nil || got.Status != "deleted" {
		t.Fatalf("resume with children: %+v %v", got, e)
	}
	if n := datasetCount(t, s, follow.ID, headers.ID, observations.ID); n != 0 {
		t.Fatalf("%d of 3 datasets left", n)
	}
}
