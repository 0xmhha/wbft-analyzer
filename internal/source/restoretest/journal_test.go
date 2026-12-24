package restoretest

import (
	"errors"
	"slices"
	"testing"

	"github.com/0xmhha/wbft/observe/journal"
)

func TestRecordedJournalHasTheRestoreVersionsOfTheCore(t *testing.T) {
	for name, c := range map[string]struct {
		options Options
		want    []uint64
	}{
		"one run":                {Options{}, []uint64{1, 1, 1, 1}},
		"several runs":           {Options{LostBlock: true}, []uint64{1, 1, 2, 2}},
		"several runs, retry":    {Options{LostBlock: true, Retry: true}, []uint64{1, 1, 2, 2}},
		"several runs and steps": {Options{LostBlock: true, Steps: true}, []uint64{1, 1, 2, 2}},
	} {
		t.Run(name, func(t *testing.T) {
			recorded := Record(t, c.options)
			var versions []uint64
			for _, r := range Restores(t, recorded.Dir) {
				versions = append(versions, r.Version)
			}
			if !slices.Equal(versions, c.want) {
				t.Fatal(versions)
			}
			// The core's own check follows every restore from the log.
			records, err := journal.ReadAll(nil, recorded.Dir)
			if err != nil {
				t.Fatal(err)
			}
			check, err := journal.CheckRestoreSources(records, journal.CoreSourceLimits{Records: 4096, Runs: 16, Steps: 4096, Environments: 4096, Outputs: 16384, Bytes: 32 << 20})
			if err != nil || check.Status != "consistent" {
				t.Fatalf("%+v %v", check, err)
			}
			SetLastVersion(t, recorded.Dir, 3)
			if _, err := journal.ReadAll(nil, recorded.Dir); !errors.Is(err, journal.ErrRecord) {
				t.Fatal("the core reads a later version", err)
			}
		})
	}
}
