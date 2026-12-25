package messages

import (
	"context"
	"encoding/json"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/types"
)

var windowStart = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// windowJournal has the steps 1 to 4 of one run. Step n is entered at n times
// 10 ms and completed 3 ms later; its outcome has no clock of its own.
func windowJournal(t *testing.T) Manifest {
	t.Helper()
	dir := t.TempDir()
	w, e := journal.Open(journal.Options{Dir: dir, Synchronous: true}, journal.Identity{Self: types.Address{19: 1}, Run: "window", ChainID: big.NewInt(7)})
	if e != nil {
		t.Fatal(e)
	}
	w.Put(journal.Record{Body: &journal.PeerRec{PeerIdx: 1, Addr: types.Address{19: 2}, Event: "attached"}})
	for n := 1; n <= 4; n++ {
		entry := time.Duration(n) * 10 * time.Millisecond
		w.Put(journal.Record{Body: &journal.OutcomeRec{Code: 0x13, Outcome: event.Accept, DedupKey: types.Hash{byte(n)}, Step: uint64(n), Row: -1}})
		w.Put(journal.Record{Body: &journal.StepRec{EngineRun: 1, Step: uint64(n), Mono: entry + 3*time.Millisecond, WallNs: windowStart.Add(entry + 3*time.Millisecond).UnixNano(), Entry: &journal.StepMoment{Mono: entry, WallNs: windowStart.Add(entry).UnixNano()}}})
		w.Put(journal.Record{Body: &journal.PeerRec{PeerIdx: uint32(n + 1), Addr: types.Address{19: byte(n + 2)}, Event: "attached"}})
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	return Manifest{Format: Format, Name: "window", Network: logs.Network{ChainID: "7", GenesisHash: genesis}, Clock: Clock{Model: "unknown"}, Inputs: []Input{{ID: "journal", Kind: "journal", Node: self, Path: dir}}}
}

func windowAt(ms int) string {
	return windowStart.Add(time.Duration(ms) * time.Millisecond).Format(time.RFC3339Nano)
}

func readWindow(t *testing.T, m Manifest) ([]string, Stats) {
	t.Helper()
	plan, _, e := Prepare(context.Background(), m)
	if e != nil {
		t.Fatal(e)
	}
	kept := []string{}
	stats, e := Read(context.Background(), plan[0], "7", genesis, func(r Record) error {
		name := r.Type
		if r.Step != "" {
			name += r.Step
		}
		kept = append(kept, name)
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	return kept, stats
}

func TestJournalWindowKeepsWholeStepsAndTheCompletionBefore(t *testing.T) {
	m := windowJournal(t)
	whole, stats := readWindow(t, m)
	if len(whole) != 14 || stats.PartialRuns != 0 || stats.Records != 14 {
		t.Fatal("reading without a window changed", whole, stats)
	}
	for name, c := range map[string]struct {
		from, to int
		want     []string
		partial  int64
	}{
		// A step belongs to the window of its entry, as its events do.
		"at the entries":          {20, 30, []string{"segment", "step1", "outcome2", "step2", "conn", "outcome3", "step3", "conn"}, 1},
		"after an entry":          {21, 32, []string{"segment", "step2", "outcome3", "step3", "conn"}, 1},
		"end before a completion": {10, 11, []string{"segment", "conn", "outcome1", "step1", "conn"}, 1},
		"everything":              {0, 100, whole, 0},
		"nothing":                 {50, 60, []string{"segment"}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			m := m
			m.FromWall, m.ToWall = windowAt(c.from), windowAt(c.to)
			kept, stats := readWindow(t, m)
			if !slices.Equal(kept, c.want) {
				t.Fatal(kept)
			}
			// Readers that need a whole run refuse an input with partial runs.
			if stats.PartialRuns != c.partial || stats.Records != 14 {
				t.Fatal("the cut is not visible in the statistics", stats)
			}
		})
	}
}

func TestMessageWindowIsCheckedAndRecorded(t *testing.T) {
	m := windowJournal(t)
	_, plain, e := Prepare(context.Background(), m)
	if e != nil || strings.Contains(string(plain), "from_t") {
		t.Fatal("a manifest without a window has other metadata than before", string(plain), e)
	}
	m.FromWall, m.ToWall = "2020-01-01T09:00:00.02+09:00", windowAt(30)
	_, raw, e := Prepare(context.Background(), m)
	var meta struct {
		From string `json:"from_t"`
		To   string `json:"to_t"`
	}
	if e != nil || json.Unmarshal(raw, &meta) != nil || meta.From != windowAt(20) || meta.To != windowAt(30) {
		t.Fatal(string(raw), e)
	}
	for name, change := range map[string]func(*Manifest){
		"no end":   func(m *Manifest) { m.ToWall = "" },
		"no start": func(m *Manifest) { m.FromWall = "" },
		"reversed": func(m *Manifest) { m.FromWall, m.ToWall = windowAt(30), windowAt(20) },
		"no time":  func(m *Manifest) { m.FromWall = "20" },
		"not a journal": func(m *Manifest) {
			m.Inputs = []Input{writeFrames(t, []map[string]any{{"type": "conn", "seq": 1, "t_wall": windowAt(20), "t_mono_ns": 1, "event": "attached"}}, nil)}
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := m
			change(&m)
			if _, _, e := Prepare(context.Background(), m); e == nil || !strings.Contains(e.Error(), "window") {
				t.Fatal(e)
			}
		})
	}
}
