package messages

import (
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xmhha/wbft/observe/journal"
	"github.com/0xmhha/wbft/types"
)

func syntheticSyncJournal(t *testing.T, mode string) string {
	t.Helper()
	dir := t.TempDir()
	id := journal.Identity{Self: types.Address{0xaa}, Run: "controlled-sync", ChainID: big.NewInt(9), Core: journal.CoreOptions{SyncTrace: 1}}
	if mode == "missing-capability" {
		id.Core.SyncTrace = 0
	}
	if mode == "future-capability" {
		id.Core.SyncTrace = journal.SyncTraceGapVersion + 1
	}
	if mode == "gap-capability" || mode == "limited-first-stop" {
		id.Core.SyncTrace = journal.SyncTraceGapVersion
	}
	w, err := journal.Open(journal.Options{Dir: dir, Synchronous: true}, id)
	if err != nil {
		t.Fatal(err)
	}
	switch mode {
	case "changing-capability":
		changed := id
		changed.Core.SyncTrace = 0
		w.Put(journal.Record{Body: &journal.SegmentRec{Identity: changed}})
	case "reappearing-writer":
		other := id
		other.Run = "another-controlled-writer"
		w.Put(journal.Record{Body: &journal.SegmentRec{Identity: other}})
		w.Put(journal.Record{Body: &journal.SegmentRec{Identity: id}})
	case "missing-request-prefix":
		w.Put(journal.Record{Body: &journal.SyncRec{Stage: "requested", Request: 2, Syncing: true}})
		w.Put(journal.Record{Body: &journal.SyncRec{Stage: "processed", Request: 2, Operation: 1, Syncing: true, Action: "stop", RunningBefore: true, EventsAvailable: true, EventBefore: 9, EventAfter: 10}})
	case "gap-capability":
		w.Put(journal.Record{Body: &journal.SyncRec{Stage: "requested", Request: 1, Syncing: true, Gap: 64, GapKnown: true}})
		w.Put(journal.Record{Body: &journal.SyncRec{Stage: "processed", Request: 1, Operation: 1, Syncing: true, FirstBefore: true, FirstAfter: true, RunningBefore: true, Action: "stop", EventsAvailable: true, EventBefore: 9, EventAfter: 10, Gap: 64, GapKnown: true, Reason: "resync_gap", MinGap: 32, MaxStallMs: 30000}})
	case "limited-first-stop":
		w.Put(journal.Record{Body: &journal.SyncRec{Stage: "requested", Request: 1, Syncing: true}})
		w.Put(journal.Record{Body: &journal.SyncRec{Stage: "processed", Request: 1, Operation: 1, Syncing: true, RunningBefore: true, Action: "stop", EventsAvailable: true, EventBefore: 9, EventAfter: 10, MaxStallMs: 30000}})
		w.Put(journal.Record{Body: &journal.SyncRec{Stage: "processed", Request: 1, Operation: 2, Syncing: true, RunningAfter: true, Action: "start", EventsAvailable: true, EventBefore: 10, EventAfter: 12, Reason: "resync_stall", MaxStallMs: 30000}})
	case "gap-fields-without-capability":
		w.Put(journal.Record{Body: &journal.SyncRec{Stage: "requested", Request: 1, Syncing: true, Gap: 64, GapKnown: true}})
	case "exhausted-identity":
		w.Put(journal.Record{Body: &journal.SyncRec{Stage: "requested", Syncing: true, SequenceExhausted: true}})
		w.Put(journal.Record{Body: &journal.SyncRec{Stage: "processed", Syncing: true, Action: "none", SequenceExhausted: true}})
	default:
		w.Put(journal.Record{Body: &journal.SyncRec{Stage: "requested", Request: 1, Syncing: true}})
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSyncJournalRejectsUnsupportedOrChangingIdentityBeforeEmission(t *testing.T) {
	for _, mode := range []string{"missing-capability", "future-capability", "changing-capability", "reappearing-writer"} {
		t.Run(mode, func(t *testing.T) {
			rows, _, err := readSyncFixture(t, syntheticSyncJournal(t, mode), "journal")
			if err == nil || len(rows) != 0 {
				t.Fatal("ambiguous source emitted metadata", len(rows), err)
			}
		})
	}
}

func TestSyncJournalKeepsMissingPrefixAndExhaustedIdentitiesIncomplete(t *testing.T) {
	for _, mode := range []string{"missing-request-prefix", "exhausted-identity"} {
		t.Run(mode, func(t *testing.T) {
			rows, _, err := readSyncFixture(t, syntheticSyncJournal(t, mode), "journal")
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 3 || rows[0].SyncTrace == nil || rows[0].SyncTrace.Complete == nil || *rows[0].SyncTrace.Complete {
				t.Fatal("incomplete source claimed complete", rows)
			}
			for _, r := range rows[1:] {
				if r.SyncEvidence == nil || r.SyncEvidence.Complete || r.SyncEvidence.Request != nil {
					t.Fatal("invented source relationship", r)
				}
				if r.SyncControl.Stage == "processed" && (r.SyncControl.RequestSource == nil || *r.SyncControl.RequestSource.Available) {
					t.Fatal("missing identity linked to a request", r)
				}
			}
		})
	}
}

func TestSyncJournalDamagedTailDoesNotEmitClosedEvidence(t *testing.T) {
	dir := t.TempDir()
	files, err := os.ReadDir("testdata/sync-combined/journal")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if file.IsDir() {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("testdata/sync-combined/journal", file.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Ext(file.Name()) == ".wal" {
			raw = append(raw, 0xff)
		}
		if err := os.WriteFile(filepath.Join(dir, file.Name()), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rows, _, err := readSyncFixture(t, dir, "journal")
	if err == nil || len(rows) != 0 {
		t.Fatal("damaged prefix emitted closed sync evidence", len(rows), err)
	}
}

// A node with pause_on_resync declares sync trace version 2 and its records
// may carry the gap fields. The projection keeps the control cursors of the
// records and the declared version; it has no field for the gap evidence.
func TestSyncJournalReadsTheGapVersionDeclaration(t *testing.T) {
	rows, _, err := readSyncFixture(t, syntheticSyncJournal(t, "gap-capability"), "journal")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0].SyncTrace == nil || rows[0].SyncTrace.Version != "2" || rows[1].SyncControl == nil || rows[1].SyncControl.Stage != "requested" || rows[2].SyncControl == nil || rows[2].SyncControl.Action != "stop" || rows[2].SyncControl.EventBefore != "9" || rows[2].SyncControl.EventAfter != "10" {
		t.Fatal("gap version source changed", rows)
	}
}

// A node with limit_first_sync_stop declares version 2 too. The start after
// its limit is a second handling of the request that stopped the core, with
// the first-success guard still unset; both handlings keep their link to it.
func TestSyncJournalReadsTheStartAfterALimitedFirstStop(t *testing.T) {
	rows, _, err := readSyncFixture(t, syntheticSyncJournal(t, "limited-first-stop"), "journal")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 || rows[0].SyncTrace == nil || rows[0].SyncTrace.Version != "2" || rows[0].SyncTrace.Requests != "1" || rows[0].SyncTrace.Operations != "2" {
		t.Fatal("limited stop source changed", rows)
	}
	for i, action := range []string{"stop", "start"} {
		c := rows[2+i].SyncControl
		if c == nil || c.Stage != "processed" || c.Request != "1" || c.Action != action || *c.FirstBefore || *c.FirstAfter || *c.RunningAfter != (action == "start") ||
			c.RequestSource == nil || !*c.RequestSource.Available {
			t.Fatal("limited stop handling changed", action, rows[2+i])
		}
	}
}

// The gap fields exist only in records of version 2. A version 1 journal
// that carries them is ambiguous and is refused before any row is emitted.
func TestSyncJournalRefusesGapFieldsOfAVersionWithoutThem(t *testing.T) {
	rows, _, err := readSyncFixture(t, syntheticSyncJournal(t, "gap-fields-without-capability"), "journal")
	if err == nil || len(rows) != 0 {
		t.Fatal("gap fields accepted under version 1", len(rows), err)
	}
}
