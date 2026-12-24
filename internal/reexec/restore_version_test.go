package reexec

import (
	"context"
	"slices"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/messages"
	"github.com/0xmhha/wbft-analyzer/internal/source/restoretest"
)

// A start that restores several runs writes a restore record of the second
// version. The plan reads all steps behind it and does not call the journal
// damaged; a later version ends the reading under its own name.
func TestPlanNamesRestoreRecordsByVersion(t *testing.T) {
	for name, c := range map[string]struct {
		options restoretest.Options
		version []uint64 // of the last restore record, with further fields
		issue   string
		last    int // steps of the last run
	}{
		"one run":         {restoretest.Options{Steps: true}, nil, "runtime_sources_require_dedicated_check", 7},
		"several runs":    {restoretest.Options{Steps: true, LostBlock: true}, nil, "runtime_sources_require_dedicated_check", 7},
		"with retry":      {restoretest.Options{Steps: true, LostBlock: true, Retry: true}, nil, "retry_sources_require_dedicated_check", 7},
		"later version":   {restoretest.Options{Steps: true, LostBlock: true}, []uint64{3, 9}, "unknown_restore_record_version", 6},
		"later and retry": {restoretest.Options{Steps: true, LostBlock: true, Retry: true}, []uint64{3}, "unknown_restore_record_version", 6},
		"no version":      {restoretest.Options{Steps: true, LostBlock: true}, []uint64{0}, "damaged_journal", 6},
	} {
		t.Run(name, func(t *testing.T) {
			recorded := restoretest.Record(t, c.options)
			if c.version != nil {
				restoretest.SetLastVersion(t, recorded.Dir, c.version[0], c.version[1:]...)
			}
			input := messages.Input{ID: "restored", Kind: "journal", Node: recorded.Node, Path: recorded.Dir}
			summary, err := messages.Fingerprint(context.Background(), input)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := Inspect(context.Background(), messages.Prepared{Input: input, Summary: summary}, recorded.Chain, restoretest.ChainID, recorded.Genesis, 1, 2)
			if err != nil || plan.JournalIssue != c.issue {
				t.Fatal(plan.JournalIssue, err)
			}
			last := 0
			for _, step := range plan.Steps {
				if step.Completeness != "not_possible" || !slices.Contains(step.Issues, c.issue) {
					t.Fatal("step of a journal without a replay model counts", step)
				}
				if step.Run == "run-4" {
					last++
				}
			}
			if last != c.last {
				t.Fatal("steps of the last run", last)
			}
		})
	}
}
