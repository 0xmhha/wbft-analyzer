package api

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/ingest"
	"github.com/0xmhha/wbft-analyzer/internal/source/headers"
	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
	"github.com/0xmhha/wbft-analyzer/internal/store"
)

// The recorded node runs as a validator, twice without its signer, and as a
// validator again. Every answer names one node and says when it had no signer.
func TestRunsWithoutSignerAreRunsOfTheNode(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	const node = "0x0fd1eba2ecc6005c468232eb89856ee82accf120"
	path, err := filepath.Abs("../source/events/testdata/signer-recovery.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	m := logs.Manifest{Format: logs.ManifestFormat, Name: "recovery", Run: "recovery", Clock: "shared-host", Network: logs.Network{ChainID: "7", GenesisHash: "0x" + strings.Repeat("0", 64)}, Inputs: []logs.File{{ID: "events", Node: node, Kind: "events", Path: path}}}

	// The zero address is refused with the address to declare.
	wrong := m
	wrong.Name, wrong.Inputs = "wrong", []logs.File{{ID: "events", Node: "0x" + strings.Repeat("0", 40), Kind: "events", Path: path}}
	if _, err := ingest.Run(ctx, s, wrong, nil); err == nil || !strings.Contains(err.Error(), "declare "+node) {
		t.Fatalf("zero address: %v", err)
	}

	result, err := ingest.Run(ctx, s, m, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := client{t, (&Server{Store: s}).Handler()}
	base := fmt.Sprintf("/v1/networks/%d/datasets/%d", result.NetworkID, result.DatasetID)
	first := logs.RunWithoutSigner{Run: "run-2", FirstLine: 19, LastLine: 21, From: "2023-11-14T22:13:22.1Z", To: "2023-11-14T22:13:22.2Z", Stopped: true}
	second := logs.RunWithoutSigner{Run: "run-3", FirstLine: 22, LastLine: 27, From: "2023-11-14T22:13:23.2Z", To: "2023-11-14T22:13:23.4Z", Stopped: true}

	var inputs struct {
		Inputs []store.LogInput `json:"inputs"`
	}
	if c.do("GET", base+"/inputs", nil, &inputs) != 200 || len(inputs.Inputs) != 1 || inputs.Inputs[0].Node != node || !reflect.DeepEqual(inputs.Inputs[0].Stats.RunsWithoutSigner, []logs.RunWithoutSigner{first, second}) {
		t.Fatalf("%+v", inputs)
	}
	for line, want := range map[int]bool{18: false, 19: true, 27: true, 28: false} {
		var e store.LogEvent
		if c.do("GET", fmt.Sprintf("%s/events/events/%d", base, line), nil, &e) != 200 || e.Node != node || e.WithoutSigner != want {
			t.Errorf("line %d: %+v", line, e)
		}
	}

	window := func(from, to string) store.ReplayNode {
		t.Helper()
		var w store.ReplayWindow
		if c.do("GET", base+"/replay/window?from_t=2023-11-14T22:13:"+from+"Z&to_t=2023-11-14T22:13:"+to+"Z", nil, &w) != 200 || len(w.Nodes) != 1 || w.Nodes[0].Node != node {
			t.Fatalf("%+v", w)
		}
		return w.Nodes[0]
	}
	if n := window("20", "30"); !reflect.DeepEqual(n.RunsWithoutSigner, []logs.RunWithoutSigner{first, second}) {
		t.Errorf("%+v", n)
	}
	if n := window("22.15", "22.16"); !reflect.DeepEqual(n.RunsWithoutSigner, []logs.RunWithoutSigner{first}) || !n.Initial.State.WithoutSigner {
		t.Errorf("%+v", n)
	}
	if n := window("24.41", "24.5"); n.RunsWithoutSigner == nil || len(n.RunsWithoutSigner) != 0 || n.Initial.State.WithoutSigner {
		t.Errorf("%+v", n)
	}

	// The clock steps back by two seconds before the stop record of the second
	// run. The window at the time of its other records still has the run.
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	lines[26] = strings.Replace(lines[26], "22:13:23.4Z", "22:13:21.4Z", 1)
	stepped := m
	stepped.Name, stepped.Inputs = "stepped", []logs.File{{ID: "events", Node: node, Kind: "events", Path: filepath.Join(t.TempDir(), "events.jsonl")}}
	if err := os.WriteFile(stepped.Inputs[0].Path, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	other, err := ingest.Run(ctx, s, stepped, nil)
	if err != nil {
		t.Fatal(err)
	}
	var w store.ReplayWindow
	back := second
	back.From, back.To = "2023-11-14T22:13:21.4Z", "2023-11-14T22:13:23.3Z"
	if c.do("GET", fmt.Sprintf("/v1/networks/%d/datasets/%d/replay/window?from_t=2023-11-14T22:13:23.25Z&to_t=2023-11-14T22:13:23.35Z", other.NetworkID, other.DatasetID), nil, &w) != 200 || len(w.Nodes) != 1 || !reflect.DeepEqual(w.Nodes[0].RunsWithoutSigner, []logs.RunWithoutSigner{back}) {
		t.Errorf("%+v", w.Nodes)
	}

	hd, release, err := s.BeginRange(ctx, store.NetworkKey{ChainID: "7", GenesisHash: m.Network.GenesisHash}, "headers", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	release()
	hashes := []string{"0x" + strings.Repeat("0", 64), "0x69abf088b58d853b079be369c9a5de9f5c328389f09553a1d1d42523188a46ac", "0x89de4765075045f270f4c6f6220f6f9cb48863b0d76dc060404e8176348e77e8", "0xaea0274527cd93885ade10d99725df258f4e22dcf77e57ed74fb9b703808b522", "0x" + strings.Repeat("4", 64), "0x" + strings.Repeat("5", 64)}
	facts, copies := []headers.Fact{}, []headers.Copy{}
	seals := []int64{0, 1, 2}
	for i := 1; i <= 5; i++ {
		facts = append(facts, headers.Fact{Index: fmt.Sprint(i), Number: fmt.Sprint(i), Hash: hashes[i], ParentHash: hashes[i-1], Policy: "0", EpochInfo: json.RawMessage(`null`), PrevPrepared: seals, PrevCommitted: seals,
			Validators: []string{fmt.Sprintf("0x%040x", 1), fmt.Sprintf("0x%040x", 2), fmt.Sprintf("0x%040x", 3), node}})
		copies = append(copies, headers.Copy{Index: fmt.Sprint(i), Hash: hashes[i], Node: "observer", Prepared: seals, Committed: seals})
	}
	if err := s.PutHeaders(ctx, hd.ID, hd.NetworkID, facts, copies, 5); err != nil {
		t.Fatal(err)
	}
	if err := s.FinishRange(ctx, hd.ID, 5, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RebuildMissing(ctx, result.DatasetID, 0, 1, 4); err != nil {
		t.Fatal(err)
	}
	var page MissingPage
	if c.do("GET", base+"/missing?from=1&to=4&validator="+node, nil, &page) != 200 || len(page.Cells) != 8 {
		t.Fatalf("%+v", page)
	}
	for _, cell := range page.Cells {
		if want := cell.Height == "3"; want != (cell.Reason == "node_without_signer") || want && cell.Class != "UNKNOWN" {
			t.Errorf("height %s %s: %s %s", cell.Height, cell.Phase, cell.Class, cell.Reason)
		}
		t.Log(cell.Height, cell.Phase, cell.Class, cell.Reason)
	}
}
