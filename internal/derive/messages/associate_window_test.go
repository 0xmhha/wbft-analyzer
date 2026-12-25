package messages

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
	source "github.com/0xmhha/wbft-analyzer/internal/source/messages"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/types"
)

// The same window over a journal and the events of its run keeps the same
// steps on both sides, wherever its bounds fall.
func TestAssociationMatchesWithinOneWindow(t *testing.T) {
	const steps = 5
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	genesis := "0x0000000000000000000000000000000000000000000000000000000000000000"
	dir := t.TempDir()
	w, e := journal.Open(journal.Options{Dir: dir, Synchronous: true}, journal.Identity{Self: types.Address{19: 1}, Run: "window", ChainID: big.NewInt(7)})
	if e != nil {
		t.Fatal(e)
	}
	events := []logs.Event{}
	for n := 1; n <= steps; n++ {
		entry, key := time.Duration(n)*10*time.Millisecond, types.Hash{byte(n)}
		w.Put(journal.Record{Body: &journal.OutcomeRec{Code: 0x13, Outcome: event.Accept, DedupKey: key, Step: uint64(n), Row: -1}})
		w.Put(journal.Record{Body: &journal.StepRec{EngineRun: 1, Step: uint64(n), Mono: entry + 3*time.Millisecond, WallNs: start.Add(entry + 3*time.Millisecond).UnixNano(), Entry: &journal.StepMoment{Mono: entry, WallNs: start.Add(entry).UnixNano()}}})
		mono := big.NewInt(int64(entry)).String()
		events = append(events, logs.Event{Input: "e", Node: "0x0000000000000000000000000000000000000001", Run: "window", Line: int64(n), Wall: start.Add(entry).Format(time.RFC3339Nano), Mono: &mono,
			Record: event.Record{Src: "event", Kind: event.MsgOutcome, Fields: map[string]any{"step": big.NewInt(int64(n)).String(), "engine_run": "1", "dedup_key": key.Hex(), "code": "19", "outcome": "ACCEPT"}}})
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	for from := 11; from <= 10*steps; from++ {
		for to := from; to <= 10*steps+5; to++ {
			a, b := start.Add(time.Duration(from)*time.Millisecond), start.Add(time.Duration(to)*time.Millisecond)
			plan, _, e := source.Prepare(context.Background(), source.Manifest{Format: source.Format, Name: "window", Network: logs.Network{ChainID: "7", GenesisHash: genesis}, Clock: source.Clock{Model: "unknown"},
				FromWall: a.Format(time.RFC3339Nano), ToWall: b.Format(time.RFC3339Nano), Inputs: []source.Input{{ID: "j", Kind: "journal", Node: "0x0000000000000000000000000000000000000001", Path: dir}}})
			if e != nil {
				t.Fatal(e)
			}
			records := []source.Record{}
			if _, e = source.Read(context.Background(), plan[0], "7", genesis, func(r source.Record) error { records = append(records, r); return nil }); e != nil {
				t.Fatal(e)
			}
			kept := []logs.Event{}
			for _, x := range events {
				if (logs.Plan{From: a, To: b}).Includes(x.Wall) {
					kept = append(kept, x)
				}
			}
			if len(kept) == 0 {
				continue
			}
			if p := VerifyAssociation(records, kept); p.Status != "matched" || p.MatchedAnchors != int64(len(kept)) {
				t.Fatalf("window %d to %d ms: %d events, %+v", from, to, len(kept), p)
			}
		}
	}
}
