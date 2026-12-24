package failuresources

import (
	"context"
	"errors"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/restoretest"
	"github.com/0xmhha/wbft/observe/journal"
)

// A validator that restored several runs gives the same result as one that
// restored one run. A later version of the record is unavailable evidence.
func TestRestoreRecordVersions(t *testing.T) {
	limits := journal.ReceiveFailureLimits{Caches: 16, Inbox: journal.InboxLimits{Core: journal.CoreSourceLimits{Records: 4096, Runs: 16, Steps: 4096, Environments: 4096, Outputs: 16384, Bytes: 32 << 20}, Operations: 4096, Entries: 4096, Peers: 64, Frames: 4096, Bytes: 32 << 20}}
	check := func(options restoretest.Options, version ...uint64) (journal.ReceiveFailureCheck, error) {
		t.Helper()
		dir := restoretest.Record(t, options).Dir
		if len(version) != 0 {
			restoretest.SetLastVersion(t, dir, version[0], version[1:]...)
		}
		return Check(context.Background(), dir, limits)
	}
	one, err := check(restoretest.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if several, err := check(restoretest.Options{LostBlock: true}); err != nil || several != one {
		t.Fatalf("%+v %v, with one run %+v", several, err, one)
	}
	if later, err := check(restoretest.Options{LostBlock: true}, 3, 9); err != nil || later.Status != "unavailable" || later.Reason != "unknown_restore_record_version" || later.Scope != one.Scope || later.ScheduleStatus != "unavailable" || later.PhysicalStatus != "unavailable" {
		t.Fatalf("%+v %v", later, err)
	}
	if got, err := check(restoretest.Options{LostBlock: true}, 0); !errors.Is(err, ErrInput) {
		t.Fatalf("%+v %v", got, err)
	}
}
