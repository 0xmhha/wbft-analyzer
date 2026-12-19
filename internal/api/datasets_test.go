package api

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/ingest"
	"github.com/0xmhha/wbft-analyzer/internal/store"
	"github.com/jackc/pgx/v5"
)

func TestDatasetDeletionScopeConfirmationAndDurableResult(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	d, release, e := s.BeginMessages(ctx, store.NetworkKey{ChainID: "8", GenesisHash: "0x" + strings.Repeat("a", 64)}, "synthetic-delete", json.RawMessage(`{}`))
	if e != nil {
		t.Fatal(e)
	}
	release()
	c := client{t, (&Server{Store: s, Reporter: &ingest.Reporter{Store: s}}).Handler()}
	path := fmt.Sprintf("/v1/networks/%d/datasets/%d", d.NetworkID, d.ID)
	var info store.DatasetInputStorage
	if c.do("GET", path+"/input-storage", nil, &info) != 200 || info.State != "empty" {
		t.Fatal(info)
	}
	for _, body := range []string{`{}`, `{"confirm_name":"synthetic-delete","extra":true}`, `{"confirm_name":"synthetic-delete"} {}`} {
		if code := c.do("DELETE", path, []byte(body), nil); code != 400 {
			t.Fatal(body, code)
		}
	}
	if code := c.do("DELETE", path, []byte(`{"confirm_name":"wrong"}`), nil); code != 409 {
		t.Fatal(code)
	}
	wrong := fmt.Sprintf("/v1/networks/%d/datasets/%d", d.NetworkID+1, d.ID)
	if code := c.do("DELETE", wrong, []byte(`{"confirm_name":"synthetic-delete"}`), nil); code != 404 {
		t.Fatal(code)
	}
	if code := c.do("DELETE", path+"?force=1", []byte(`{"confirm_name":"synthetic-delete"}`), nil); code != 400 {
		t.Fatal(code)
	}
	var result store.DatasetDeletion
	if c.do("DELETE", path, []byte(`{"confirm_name":"synthetic-delete"}`), &result) != 200 || result.Status != "deleted" || result.Files != 0 {
		t.Fatal(result)
	}
	var saved store.DatasetDeletion
	if c.do("GET", path+"/deletion", nil, &saved) != 200 || saved.Dataset != d.ID || saved.Status != "deleted" {
		t.Fatal(saved)
	}
	b, _ := json.Marshal(saved)
	for _, secret := range []string{"root", "token", "owner", "path"} {
		if strings.Contains(string(b), `"`+secret+`"`) {
			t.Fatal("private storage identity exposed", string(b))
		}
	}
	if code := c.do("GET", path+"/input-storage", nil, nil); code != 404 {
		t.Fatal(code)
	}
	if c.do("DELETE", path, []byte(`{"confirm_name":"synthetic-delete"}`), &saved) != 200 {
		t.Fatal(saved)
	}
}

// TestDeleteFollowWithChildren: a follow dataset with child datasets is
// not deleted alone (409); with_children deletes it with them.
func TestDeleteFollowWithChildren(t *testing.T) {
	s, dsn := testStoreDSN(t)
	ctx := context.Background()
	key := store.NetworkKey{ChainID: "8", GenesisHash: "0x" + strings.Repeat("a", 64)}
	follow, release, e := s.BeginFollow(ctx, key, "follow", json.RawMessage(`{}`), 1, "parent")
	if e != nil {
		t.Fatal(e)
	}
	release()
	var kids []int64
	for _, name := range []string{"follow-1-1-headers", "follow-observation"} {
		d, release, e := s.BeginMessages(ctx, key, name, json.RawMessage(`{}`))
		if e != nil {
			t.Fatal(e)
		}
		release()
		kids = append(kids, d.ID)
	}
	conn, e := pgx.Connect(ctx, dsn)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if _, e = conn.Exec(ctx, `INSERT INTO follow_batches(dataset_id,from_index,to_index,headers_dataset,observations_dataset) VALUES($1,1,1,$2,$3)`,
		follow.ID, kids[0], kids[1]); e != nil {
		t.Fatal(e)
	}
	c := client{t, (&Server{Store: s, Reporter: &ingest.Reporter{Store: s}}).Handler()}
	path := fmt.Sprintf("/v1/networks/%d/datasets/%d", follow.NetworkID, follow.ID)
	var refused Error
	if code := c.do("DELETE", path, []byte(`{"confirm_name":"follow"}`), &refused); code != 409 || !strings.Contains(refused.Error, "with_children") {
		t.Fatalf("delete alone: %d %+v", code, refused)
	}
	var result store.DatasetDeletion
	if code := c.do("DELETE", path, []byte(`{"confirm_name":"follow","with_children":true}`), &result); code != 200 || result.Status != "deleted" {
		t.Fatalf("delete with children: %d %+v", code, result)
	}
	ds, e := s.Datasets(ctx, follow.NetworkID)
	if e != nil || len(ds) != 0 {
		t.Fatalf("datasets left: %+v %v", ds, e)
	}
}
