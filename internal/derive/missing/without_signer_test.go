package missing

import (
	"bytes"
	"context"
	"os"
	"reflect"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/events"
	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
	"github.com/0xmhha/wbft/observe/event"
)

const recovered = "0x0fd1eba2ecc6005c468232eb89856ee82accf120"

// recovery reads a recorded event file: the validator stops at height 2, its
// node runs twice without the signer and imports blocks 1 to 3, and the
// validator signs again at height 4.
func recovery(t *testing.T) ([]Height, []logs.Event, []Input) {
	t.Helper()
	b, err := os.ReadFile("../../source/events/testdata/signer-recovery.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var rows []logs.Event
	stats, err := events.Read(context.Background(), bytes.NewReader(b), recovered, "events", func(e logs.Event) error { rows = append(rows, e); return nil })
	if err != nil {
		t.Fatal(err)
	}
	hashes := map[string]string{"4": "0x04"}
	for _, e := range rows {
		if e.Record.Kind == event.NewHead {
			hashes[e.Record.View.Seq] = value(e, "hash")
		}
	}
	var heights []Height
	for _, n := range []string{"1", "2", "3", "4"} {
		heights = append(heights, Height{Index: n, Number: n, Round: "0", Hash: hashes[n], Validators: []string{address(1), address(2), address(3), recovered}})
	}
	return heights, rows, []Input{{ID: "events", Complete: true, Stats: stats}}
}

func prepareCells(t *testing.T, heights []Height, rows []logs.Event, inputs []Input) map[string]Cell {
	t.Helper()
	cells, err := Build(heights, rows, nil, inputs)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Cell{}
	for _, c := range cells {
		if c.Validator == recovered && c.Phase == "PREPARE" {
			out[c.Height] = c
		} else if c.Reason == "node_without_signer" && c.Validator != recovered {
			t.Errorf("another validator has the reason: %+v", c)
		}
	}
	return out
}

func TestRunWithoutSignerIsNotEvaluated(t *testing.T) {
	heights, rows, inputs := recovery(t)
	got := prepareCells(t, heights, rows, inputs)
	for height, want := range map[string][2]string{
		"1": {"NOT_SENT", "closed_native_view"}, // the first run with the signer
		"2": {"NOT_SENT", "closed_native_view"},
		"3": {"UNKNOWN", "node_without_signer"},
		"4": {"UNKNOWN", "receiver_coverage_insufficient"}, // the last run sends PREPARE
	} {
		if c := got[height]; c.Class != want[0] || c.Reason != want[1] {
			t.Errorf("height %s: %s %s, want %v", height, c.Class, c.Reason, want)
		}
	}
	c := got["3"]
	if len(c.Evidence) != 3 || c.EvidenceCount != 3 || c.ReceiverCoverage != 0 || c.Strength != "unavailable" {
		t.Fatalf("%+v", c)
	}
	for i, want := range []struct {
		role string
		line int64
	}{{"without_signer_start", 22}, {"without_signer_head", 26}, {"without_signer_end", 27}} {
		if e := c.Evidence[i]; e.Role != want.role || e.Source.Ordinal != want.line || e.Source.Run != "run-3" || e.Source.Node != recovered {
			t.Errorf("evidence %d: %+v", i, e)
		}
	}

	// A block that is not the canonical one explains nothing.
	heights[2].Hash = "0x03"
	if c := prepareCells(t, heights, rows, inputs)["3"]; c.Class != "UNKNOWN" || c.Reason != "insufficient_evidence" {
		t.Errorf("another block: %+v", c)
	}
}

// Even records that claim a vote or a closed view never count as evidence of
// the validator if they belong to a run without a signer.
func TestRunWithoutSignerIsNeverAVote(t *testing.T) {
	heights, rows, inputs := recovery(t)
	view := &event.View{Seq: "3", Round: "0"}
	forged := func(kind event.Kind, fields map[string]any) logs.Event {
		e := rows[25]
		e.Record.Kind, e.Record.View, e.Record.Fields = kind, view, fields
		return e
	}
	for name, e := range map[string]logs.Event{
		"send":        forged(event.Send, map[string]any{"seq": "9", "phase": "PREPARE", "dedup_key": "k", "cause": "broadcast"}),
		"round entry": forged(event.RoundEnter, map[string]any{"seq": "9"}),
	} {
		changed := append(append(append([]logs.Event{}, rows[:26]...), e), rows[26:]...)
		if c := prepareCells(t, heights, changed, inputs)["3"]; c.Sends != 0 || c.ReceiverCoverage != 0 || c.Reason != "node_without_signer" {
			t.Errorf("%s: %+v", name, c)
		}
	}
}

// A record of a run without a signer identifies no message and no view either:
// it must not make a vote of a run with the signer ambiguous.
func TestRunWithoutSignerIdentifiesNoVote(t *testing.T) {
	heights, rows, inputs := recovery(t)
	var send logs.Event
	for _, e := range rows {
		if e.Record.Kind == event.Send && e.Record.View != nil && e.Record.View.Seq == "4" && phase(e) == "PREPARE" {
			send = e
		}
	}
	key := value(send, "dedup_key")
	if key == "" {
		t.Fatal("no PREPARE of height 4")
	}
	want := prepareCells(t, heights, rows, inputs)["4"]
	if want.Sends != 1 {
		t.Fatalf("%+v", want)
	}
	outcome := func(author string) logs.Event {
		e := rows[25]
		e.Record.Kind, e.Record.View = event.MsgOutcome, &event.View{Seq: "4", Round: "0"}
		e.Record.Fields = map[string]any{"seq": "9", "phase": "PREPARE", "dedup_key": key, "source": author, "outcome": "ACCEPT"}
		return e
	}
	add := func(rows []logs.Event, e logs.Event) []logs.Event {
		return append(append(append([]logs.Event{}, rows[:26]...), e), rows[26:]...)
	}
	changed := add(add(rows, outcome(address(1))), outcome(address(2)))
	if c := prepareCells(t, heights, changed, inputs)["4"]; !reflect.DeepEqual(c, want) {
		t.Errorf("message: %+v\nwant %+v", c, want)
	}

	// A log line without the message key names its view by the low 64 bits only.
	weak := append([]logs.Event{}, rows...)
	for i := range weak {
		if weak[i].Input == send.Input && weak[i].Line == send.Line {
			weak[i].Record.View = nil
			weak[i].Record.Fields = map[string]any{"phase": "PREPARE", "cause": "broadcast", "msg.sequence": "4", "msg.round": "0"}
		}
	}
	want = prepareCells(t, heights, weak, inputs)["4"]
	if want.Sends != 1 {
		t.Fatalf("%+v", want)
	}
	head := rows[25]
	head.Record.View = &event.View{Seq: "18446744073709551620", Round: "0"} // 2^64 + 4
	if c := prepareCells(t, heights, add(weak, head), inputs)["4"]; !reflect.DeepEqual(c, want) {
		t.Errorf("view: %+v\nwant %+v", c, want)
	}
}
