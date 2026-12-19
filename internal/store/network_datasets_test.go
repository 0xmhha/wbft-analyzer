package store

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// TestNetworkDatasets: the datasets of a network asked for by ID are those
// that Datasets lists, by ID; an ID of another network's dataset, or of no
// dataset, is left out.
func TestNetworkDatasets(t *testing.T) {
	s, _ := testStore(t)
	ctx := context.Background()
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	begin := func(genesis, name string) Dataset {
		t.Helper()
		d, release, err := s.BeginRun(ctx, NetworkKey{ChainID: "8", GenesisHash: "0x" + strings.Repeat(genesis, 64)}, name, json.RawMessage(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		release()
		return d
	}
	a, b, c := begin("a", "first"), begin("a", "second"), begin("a", "third")
	other := begin("b", "other")
	all, err := s.Datasets(ctx, a.NetworkID)
	if err != nil || len(all) != 3 {
		t.Fatal(all, err)
	}
	for _, ids := range [][]int64{{c.ID, a.ID}, {b.ID}, {a.ID, other.ID, other.ID + 1000, a.ID}, {other.ID}, nil} {
		got, err := s.NetworkDatasets(ctx, a.NetworkID, ids...)
		if err != nil {
			t.Fatal(ids, err)
		}
		want := []Dataset{}
		for _, d := range all {
			for _, id := range ids {
				if d.ID == id {
					want = append(want, d)
					break
				}
			}
		}
		if len(got) != len(want) || (len(got) > 0 && !reflect.DeepEqual(got, want)) {
			t.Errorf("datasets %v of network %d: %+v, want %+v", ids, a.NetworkID, got, want)
		}
	}
}
