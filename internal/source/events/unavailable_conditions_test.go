package events

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
	"github.com/0xmhha/wbft/observe/event"
	"github.com/0xmhha/wbft/types"
)

// A node reports that it cannot check or build blocks any more, or that it
// waits for its validator set. The event view needs each condition.
func TestUnavailableConditionsAreRead(t *testing.T) {
	view := &event.View{Seq: "18446744073709551617", Round: "0"}
	hash := "0x" + string(bytes.Repeat([]byte("a"), 64))
	records := []event.Record{
		{Kind: event.Health, Fields: map[string]any{"what": "observation_unavailable", "error": "observation stopped at block 18446744073709551617, start the node again after the cause is fixed: write /private/operator/observation: no space left on device"}},
		{Kind: event.Health, View: view, Fields: map[string]any{"what": "validator_set_unavailable", "parent_hash": hash}},
		{Kind: event.Health, View: view, Fields: map[string]any{"what": "validator_start_generation_exhausted", "parent_hash": hash}},
	}
	var raw bytes.Buffer
	writer := event.NewWriter(&raw, types.Address{19: 1}, "unavailable")
	for i, record := range records {
		if err := writer.Write(record, event.Stamp{Wall: time.Unix(1_700_000_000+int64(i), 0), Mono: time.Duration(i) * time.Second}); err != nil {
			t.Fatal(err)
		}
	}
	var got []logs.Event
	stats, err := Read(context.Background(), &raw, "0x0000000000000000000000000000000000000001", "unavailable", func(e logs.Event) error { got = append(got, e); return nil })
	if err != nil || stats.Malformed != 0 || len(got) != len(records) {
		t.Fatalf("%+v %v", stats, err)
	}
	for i, record := range records {
		if got[i].Record.Fields["what"] != record.Fields["what"] || (record.View == nil) != (got[i].Record.View == nil) || record.View != nil && *got[i].Record.View != *record.View {
			t.Errorf("%+v, want %+v", got[i].Record, record)
		}
		// The text can hold a local path.
		if got[i].Record.Fields["error"] != nil {
			t.Error(got[i].Record.Fields)
		}
	}
}
