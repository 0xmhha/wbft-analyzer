package messages

import (
	"slices"
	"strings"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
	source "github.com/0xmhha/wbft-analyzer/internal/source/messages"
	"github.com/0xmhha/wbft/observe/event"
)

const (
	silentMember  = "0x0000000000000000000000000000000000000001"
	silentOutside = "0x00000000000000000000000000000000000000ab"
)

// silentFixture is a run of a validator with one outcome that both sources
// hold, and a later run of a second node that entered the heights 5 and 6 and
// has no outcome in either source.
func silentFixture() ([]source.Record, []logs.Event, ValidatorSets) {
	mono, wall := "7", "2020-01-01T00:00:00.000000007Z"
	records := []source.Record{
		{Input: "j1", Node: silentMember, Run: "r", Ordinal: 1, Type: "outcome", Step: "1", Key: "k", Phase: "PREPARE", Outcome: "ACCEPT"},
		{Input: "j1", Node: silentMember, Run: "r", Ordinal: 2, Type: "step", Step: "1", Wall: wall, Mono: &mono},
		{Input: "j2", Node: silentOutside, Run: "silent", Ordinal: 1, Type: "step", Step: "1", Wall: wall, Mono: &mono},
	}
	native := func(line int64, kind event.Kind, height string, fields map[string]any) logs.Event {
		e := logs.Event{Input: "e2", Node: silentOutside, Run: "silent", Line: line, Wall: wall, Mono: &mono, Record: event.Record{Src: "event", Kind: kind, Fields: fields}}
		if height != "" {
			e.Record.View = &event.View{Seq: height, Round: "0"}
		}
		return e
	}
	events := []logs.Event{
		{Input: "e1", Node: silentMember, Run: "r", Line: 1, Wall: wall, Mono: &mono, Record: event.Record{Src: "event", Kind: event.MsgOutcome, Fields: map[string]any{"step": "1", "dedup_key": "k", "phase": "PREPARE", "outcome": "ACCEPT"}}},
		native(1, event.NodeStart, "", map[string]any{"validator": true}),
		native(2, event.RoundEnter, "5", map[string]any{"is_proposer": false}),
		native(3, event.RoundEnter, "6", map[string]any{"is_proposer": false}),
	}
	return records, events, ValidatorSets{"5": {silentMember}, "6": {silentMember}}
}

func TestAssociationNamesRunOfNodeOutsideTheValidators(t *testing.T) {
	records, events, sets := silentFixture()
	p := VerifyAssociationWithValidators(records, events, sets)
	if p.Status != "matched" || p.UnanchoredRuns != 0 || p.SharedRuns != 2 {
		t.Fatal("a run of a node outside the validators refused the association", p)
	}
	want := SilentRun{Node: silentOutside, Run: "silent", Role: "not_validator", Reason: "outside_validator_sets", FromHeight: "5", ToHeight: "6"}
	if !slices.Equal(p.SilentRuns, []SilentRun{want}) {
		t.Fatalf("the silent run is not named: %+v", p.SilentRuns)
	}
	// It is named, but nothing proves the identity of its two sources.
	rs, es := AssociatedSources(records, events, p)
	if len(rs) != 2 || len(es) != 1 {
		t.Fatal("the silent run contributed to the projection", rs, es)
	}
	if rs = WithoutSilentRuns(records, p); len(rs) != 2 || rs[0].Run != "r" {
		t.Fatal("records of the silent run stayed", rs)
	}
}

func TestAssociationRefusesSilentRunThatShouldHaveOutcomes(t *testing.T) {
	for name, c := range map[string]struct {
		change func([]logs.Event, ValidatorSets) ([]logs.Event, ValidatorSets)
		role   string
		reason string
	}{
		"validator at one of its heights": {func(e []logs.Event, s ValidatorSets) ([]logs.Event, ValidatorSets) {
			s["6"] = append(s["6"], "0x00000000000000000000000000000000000000AB")
			return e, s
		}, "validator", "in_validator_set"},
		"proposer against the headers": {func(e []logs.Event, s ValidatorSets) ([]logs.Event, ValidatorSets) {
			e[3].Record.Fields["is_proposer"] = true
			return e, s
		}, "validator", "proposer"},
		"validators of one height unknown": {func(e []logs.Event, s ValidatorSets) ([]logs.Event, ValidatorSets) {
			delete(s, "6")
			return e, s
		}, "unknown", "validator_set_unavailable"},
		"no headers":       {func(e []logs.Event, _ ValidatorSets) ([]logs.Event, ValidatorSets) { return e, nil }, "unknown", "validator_set_unavailable"},
		"no round entered": {func(e []logs.Event, s ValidatorSets) ([]logs.Event, ValidatorSets) { return e[:2], s }, "unknown", "no_round_entered"},
	} {
		t.Run(name, func(t *testing.T) {
			records, events, sets := silentFixture()
			events, sets = c.change(events, sets)
			p := VerifyAssociationWithValidators(records, events, sets)
			if p.Status != "partial" || p.UnanchoredRuns != 1 {
				t.Fatal("a silent run without a proven role was accepted", p)
			}
			if len(p.SilentRuns) != 1 || p.SilentRuns[0].Role != c.role || p.SilentRuns[0].Reason != c.reason {
				t.Fatalf("%+v", p.SilentRuns)
			}
			if why := p.Refusal(); !strings.Contains(why, "silent") || !strings.Contains(why, c.reason) {
				t.Fatal("the refusal does not name the run and the reason:", why)
			}
			if rs := WithoutSilentRuns(records, p); len(rs) != len(records) {
				t.Fatal("records of a refused run were dropped", rs)
			}
		})
	}
}

func TestAssociationSilentRunWithoutSigningKey(t *testing.T) {
	records, events, _ := silentFixture()
	events[1].Record.Fields["validator"] = false
	p := VerifyAssociation(records, events[:2])
	if p.Status != "matched" || len(p.SilentRuns) != 1 || p.SilentRuns[0].Reason != "started_without_signing_key" || p.SilentRuns[0].Role != "not_validator" {
		t.Fatal(p)
	}
	// The role of a silent run never hides a contradiction or a missing anchor.
	conflict := slices.Clone(events[:2])
	conflict[0].Record.Fields = map[string]any{"step": "1", "dedup_key": "other", "phase": "PREPARE", "outcome": "ACCEPT"}
	if p = VerifyAssociation(records, conflict); p.Status != "conflict" {
		t.Fatal(p)
	}
	if p = VerifyAssociation(records[1:], events[:2]); p.Status == "matched" {
		t.Fatal("only silent runs or missing anchors proved an association", p)
	}
}
