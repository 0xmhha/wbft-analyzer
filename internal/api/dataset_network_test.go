package api

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/ingest"
	"github.com/0xmhha/wbft-analyzer/internal/store"
)

// TestDatasetOfAnotherNetwork: a dataset path or the dataset of a header
// copy names a dataset of the network in the path. A dataset of another
// network is 404 and one of the wrong kind is 400, as for a dataset that
// does not exist.
func TestDatasetOfAnotherNetwork(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	c := client{t, (&Server{Store: s, Reporter: &ingest.Reporter{Store: s}}).Handler()}
	begin := func(genesis, name string, kind func(context.Context, store.NetworkKey, string, json.RawMessage) (store.Dataset, func(), error)) store.Dataset {
		t.Helper()
		d, release, err := kind(ctx, store.NetworkKey{ChainID: "8", GenesisHash: "0x" + strings.Repeat(genesis, 64)}, name, json.RawMessage(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		release()
		return d
	}
	run, rng := begin("a", "synthetic-run", s.BeginRun), begin("a", "synthetic-range", s.BeginRange)
	otherRun, otherRange := begin("b", "synthetic-other-run", s.BeginRun), begin("b", "synthetic-other-range", s.BeginRange)
	net := fmt.Sprintf("/v1/networks/%d", run.NetworkID)
	for path, want := range map[string]int{
		fmt.Sprintf("%s/datasets/%d/inputs", net, run.ID):                                200,
		fmt.Sprintf("%s/datasets/%d/inputs", net, otherRun.ID):                           404,
		fmt.Sprintf("%s/datasets/%d/inputs", net, rng.ID):                                400,
		fmt.Sprintf("%s/datasets/%d/inputs", net, otherRange.ID+1000):                    404,
		fmt.Sprintf("%s/headers?from=1&to=1&dataset=%d&node=node-1", net, rng.ID):        200,
		fmt.Sprintf("%s/headers?from=1&to=1&dataset=%d&node=node-1", net, otherRange.ID): 404,
	} {
		if got := c.do("GET", path, nil, nil); got != want {
			t.Errorf("GET %s: %d, want %d", path, got, want)
		}
	}
}
