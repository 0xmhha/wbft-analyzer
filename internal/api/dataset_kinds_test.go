package api

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/store"
)

// TestDatasetKindsFilter: a view that shows datasets of two kinds asks for
// both in one list, the kinds separated by commas.
func TestDatasetKindsFilter(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	key := store.NetworkKey{ChainID: "8", GenesisHash: "synthetic-kinds"}
	run, release, err := s.BeginRun(ctx, key, "synthetic-run", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	release()
	messages, release, err := s.BeginMessages(ctx, key, "synthetic-messages", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	release()
	_, release, err = s.BeginRange(ctx, key, "synthetic-range", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	release()
	c := client{t, (&Server{Store: s}).Handler()}
	base := fmt.Sprintf("/v1/networks/%d/datasets", run.NetworkID)
	var out DatasetList
	if code := c.do("GET", base+"?kind=run,messages", nil, &out); code != 200 || len(out.Datasets) != 2 || out.Datasets[0].ID != run.ID || out.Datasets[1].ID != messages.ID {
		t.Fatalf("run and messages: status=%d rows=%+v", code, out.Datasets)
	}
	for _, query := range []string{"?kind=run,", "?kind=,run", "?kind=run,other", "?kind=,"} {
		if code := c.do("GET", base+query, nil, nil); code != 400 {
			t.Fatal("invalid dataset kinds accepted", query, code)
		}
	}
}
