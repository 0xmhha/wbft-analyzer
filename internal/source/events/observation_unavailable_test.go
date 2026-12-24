package events

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/types"
)

// The core writes the condition of a node that cannot check or build blocks
// any more with a long error text, and its schema does not list the condition.
func TestObservationUnavailableIsRead(t *testing.T) {
	var raw bytes.Buffer
	writer := event.NewWriter(&raw, types.Address{19: 1}, "stopped-observation")
	at := func(n int) event.Stamp {
		return event.Stamp{Wall: time.Unix(1_700_000_000, 0).Add(time.Duration(n) * time.Second), Mono: time.Duration(n) * time.Second}
	}
	const text = "observation stopped at block 18446744073709551617, start the node again after the cause is fixed: write /private/operator/observation: no space left on device"
	for i, record := range []event.Record{
		{Kind: event.Health, Fields: map[string]any{"what": "observation_unavailable", "error": text}},
		{Kind: event.Health, Fields: map[string]any{"what": "consensus_halted", "h": "18446744073709551617"}},
	} {
		if err := writer.Write(record, at(i)); err != nil {
			t.Fatal(err)
		}
	}
	const node = "0x0000000000000000000000000000000000000001"
	var got []logs.Event
	read := func(raw string) logs.Stats {
		t.Helper()
		got = nil
		stats, err := Read(context.Background(), strings.NewReader(raw), node, "halted", func(e logs.Event) error { got = append(got, e); return nil })
		if err != nil {
			t.Fatal(err)
		}
		return stats
	}
	if stats := read(raw.String()); stats.Malformed != 0 || stats.Events != 2 || stats.SequenceGaps != 0 {
		t.Fatalf("%+v", stats)
	}
	// The text can hold a local path, so the event view does not get it.
	if fields := got[0].Record.Fields; fields["what"] != "observation_unavailable" || fields["error"] != nil {
		t.Fatal(fields)
	}
	for name, change := range map[string][2]string{
		"another condition":  {`"observation_unavailable"`, `"observation_unknown"`},
		"unknown field":      {`"what":"observation_unavailable"`, `"what":"observation_unavailable","private":1`},
		"text is no string":  {`"error":"` + text + `"`, `"error":{"text":1}`},
		"kind of this value": {`"kind":"HEALTH","error"`, `"kind":"NODE_STOP","error"`},
	} {
		t.Run(name, func(t *testing.T) {
			changed := strings.Replace(raw.String(), change[0], change[1], 1)
			if changed == raw.String() {
				t.Fatal("record not changed", changed)
			}
			if stats := read(changed); stats.Malformed != 1 || stats.Events != 1 {
				t.Fatalf("%+v", stats)
			}
		})
	}
}
