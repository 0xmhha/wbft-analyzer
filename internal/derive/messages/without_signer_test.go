package messages

import (
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/logs"
	"github.com/0xmhha/wbft/observe/event"
)

func TestRunWithoutSignerSendsNoMessage(t *testing.T) {
	send := logs.Event{Node: "n", Input: "i", Run: "r", Line: 1, Wall: "2020-01-01T00:00:00Z", Record: event.Record{Src: "event", Kind: event.Send, View: &event.View{Seq: "1", Round: "0"}, Fields: map[string]any{"phase": "PREPARE", "dedup_key": "k"}}}
	if p := ProjectEvents([]logs.Event{send}); len(p.Endpoints) != 1 {
		t.Fatalf("%+v", p)
	}
	send.WithoutSigner = true
	if p := ProjectEvents([]logs.Event{send}); len(p.Endpoints) != 0 || p.Counts["records"] != 1 {
		t.Fatalf("%+v", p)
	}
}
