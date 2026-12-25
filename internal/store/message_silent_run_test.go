package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/headers"
	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
	source "github.com/0xmhha/wbft-analyzer/internal/source/messages"
	"github.com/0xmhha/wbft/observe/event"
)

// A node outside the validator set keeps an event file and a journal without
// message outcomes. The stored headers tell its role; without them, or at a
// height where it is a validator, the association stays refused.
func TestMixedReindexReadsTheRoleOfASilentRunFromTheHeaders(t *testing.T) {
	member, outside := fmt.Sprintf("0x%040x", 1), fmt.Sprintf("0x%040x", 9)
	for _, c := range []struct {
		name    string
		entered []string
		epoch   string // epoch information of the last stored header, height 3
		silent  string
		refusal string
	}{
		{name: "outside", entered: []string{"2", "3"}, silent: outside},
		{name: "height after the last header", entered: []string{"3", "4"}, silent: outside},
		{name: "height after an epoch header", entered: []string{"3", "4"}, epoch: `{"candidates":[]}`, silent: outside, refusal: "validator_set_unavailable"},
		{name: "height without a header", entered: []string{"3", "5"}, silent: outside, refusal: "validator_set_unavailable"},
		{name: "validator", entered: []string{"2", "3"}, silent: fmt.Sprintf("0x%040x", 2), refusal: "in_validator_set"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, _ := testStore(t)
			ctx := context.Background()
			if _, e := s.Migrate(ctx); e != nil {
				t.Fatal(e)
			}
			must := func(e error) {
				t.Helper()
				if e != nil {
					t.Fatal(e)
				}
			}
			key := NetworkKey{ChainID: "8", GenesisHash: "0x" + strings.Repeat("0", 64)}
			h, release, e := s.BeginRange(ctx, key, "headers", json.RawMessage(`{}`))
			must(e)
			release()
			facts, copies := []headers.Fact{}, []headers.Copy{}
			for i := 1; i <= 3; i++ {
				f := headers.Fact{Index: fmt.Sprint(i), Number: fmt.Sprint(i), Hash: "0x" + strings.Repeat(fmt.Sprint(i), 64), ParentHash: "0x" + strings.Repeat(fmt.Sprint(i-1), 64), Validators: []string{member, fmt.Sprintf("0x%040x", 2)}, Policy: "0", EpochInfo: json.RawMessage(`null`)}
				if i == 3 && c.epoch != "" {
					f.EpochInfo = json.RawMessage(c.epoch)
				}
				facts = append(facts, f)
				copies = append(copies, headers.Copy{Index: f.Index, Hash: f.Hash, Node: "observer"})
			}
			must(s.PutHeaders(ctx, h.ID, h.NetworkID, facts, copies, 3))
			must(s.FinishRange(ctx, h.ID, 3, ""))

			m, release, e := s.BeginMessages(ctx, key, "journals", json.RawMessage(`{"clock":{"model":"shared-host"}}`))
			must(e)
			release()
			metadata, e := json.Marshal(map[string]string{"clock": "shared-host", "events_normalizer": logs.EventNormalizer})
			must(e)
			r, release, e := s.BeginRun(ctx, key, "events", metadata)
			must(e)
			release()
			for _, n := range []string{member, c.silent} {
				must(s.PutMessageInput(ctx, m.ID, source.Summary{ID: n, Node: n, Kind: "journal"}))
				must(s.PutLogInput(ctx, r.ID, logs.InputSummary{ID: n, Node: n, Kind: "events", Profile: logs.EventProfile, SHA256: strings.Repeat("b", 64), ProfileSHA256: strings.Repeat("c", 64)}))
			}
			mono, wall, digest := "7", "2020-01-01T00:00:00Z", "0x"+strings.Repeat("a", 64)
			records := []source.Record{
				{Input: member, File: "0.wal", Ordinal: 1, Seq: "1", Node: member, Run: "r", Type: "outcome", Key: digest, Phase: "PREPARE", Outcome: "ACCEPT", Step: "2"},
				{Input: member, File: "0.wal", Ordinal: 2, Seq: "2", Node: member, Run: "r", Type: "step", Step: "2", Wall: wall, Mono: &mono},
				{Input: c.silent, File: "0.wal", Ordinal: 1, Seq: "1", Node: c.silent, Run: "silent", Type: "step", Step: "1", Wall: wall, Mono: &mono},
			}
			must(s.PutMessageRecords(ctx, m.ID, records, 3))
			must(s.FinishRange(ctx, m.ID, 3, ""))
			native := func(node, run string, line int64, kind event.Kind, height string, fields map[string]any) logs.Event {
				x := logs.Event{Input: node, Node: node, Run: run, Line: line, Wall: wall, Mono: &mono, Profile: logs.EventProfile, Record: event.Record{Kind: kind, Src: "event", Fields: fields}}
				if height != "" {
					x.Record.View = &event.View{Seq: height, Round: "0"}
				}
				return x
			}
			events := []logs.Event{
				native(member, "r", 1, event.MsgOutcome, "2", map[string]any{"code": "19", "step": "2", "source": member, "dedup_key": digest, "outcome": "ACCEPT"}),
				native(c.silent, "silent", 1, event.NodeStart, "", map[string]any{"validator": true}),
			}
			for i, x := range c.entered {
				events = append(events, native(c.silent, "silent", int64(i+2), event.RoundEnter, x, map[string]any{"is_proposer": false}))
			}
			must(s.PutLogEvents(ctx, r.ID, events, int64(len(events))))
			must(s.FinishRange(ctx, r.ID, int64(len(events)), ""))

			index, e := s.RebuildMessagePairs(ctx, m.ID, r.ID)
			if c.refusal != "" {
				if e == nil || !strings.Contains(e.Error(), c.refusal) || !strings.Contains(e.Error(), c.silent) {
					t.Fatal("not refused with the run and the reason:", index.Association, e)
				}
				return
			}
			must(e)
			if a := index.Association; a == nil || a.Status != "matched" || len(a.SilentRuns) != 1 || a.SilentRuns[0].Node != c.silent || a.SilentRuns[0].Role != "not_validator" {
				t.Fatalf("%+v", index.Association)
			}
			proof, e := s.MessageAssociation(ctx, r.ID, m.ID)
			if e != nil || proof.Status != "matched" {
				t.Fatal("the read-only assessment differs", proof, e)
			}
			missing, e := s.RebuildMissing(ctx, r.ID, m.ID, 2, 2)
			if e != nil || missing.MessageRecords != 3 || missing.Cells != 4 {
				t.Fatal(missing, e)
			}
			if got, e := s.MissingIndex(ctx, r.ID); e != nil || got.Snapshot != missing.Snapshot {
				t.Fatal("the stored index is not readable", got, e)
			}
		})
	}
}
