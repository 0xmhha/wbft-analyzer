package messages

import (
	"context"
	"errors"
	"math/big"
	"reflect"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/restorerecord"
	"github.com/0xmhha/wbft-analyzer/internal/source/restoretest"
	"github.com/0xmhha/wbft/observe/journal"
)

// The message import has no restore model: it refuses a journal with restore
// sources at its first source record, whatever the versions behind it are.
func TestJournalWithRestoreSourcesIsRefusedWhole(t *testing.T) {
	for name, version := range map[string]uint64{"known versions": 2, "later version": 3} {
		t.Run(name, func(t *testing.T) {
			recorded := restoretest.Record(t, restoretest.Options{LostBlock: true, Steps: true})
			restoretest.SetLastVersion(t, recorded.Dir, version)
			err := refuse(t, recorded.Dir, recorded.Node, recorded.Genesis)
			if !RuntimeSource(err) {
				t.Fatal(err)
			}
		})
	}
}

// A journal may lack the source records before a restore record, which then
// decides the refusal.
func TestRestoreRecordIsRefusedByItsVersion(t *testing.T) {
	recorded := restoretest.Record(t, restoretest.Options{LostBlock: true})
	restores := restoretest.Restores(t, recorded.Dir)
	records, err := journal.ReadAll(nil, recorded.Dir)
	if err != nil {
		t.Fatal(err)
	}
	segment := records[0].Body.(*journal.SegmentRec)
	for name, c := range map[string]struct {
		version uint64
		want    func(error) bool
	}{
		"known version": {2, RuntimeSource},
		"later version": {3, func(err error) bool { return errors.Is(err, restorerecord.ErrVersion) && !RuntimeSource(err) }},
		"no version": {0, func(err error) bool {
			return err != nil && !errors.Is(err, restorerecord.ErrVersion) && !RuntimeSource(err)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			w, err := journal.Open(journal.Options{Dir: dir, Synchronous: true}, journal.Identity{Self: segment.Self, Run: segment.Run, ChainID: big.NewInt(7), GenesisHash: segment.GenesisHash, Core: segment.Core})
			if err != nil {
				t.Fatal(err)
			}
			w.Put(journal.Record{Body: restores[len(restores)-1]})
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			restoretest.SetLastVersion(t, dir, c.version)
			if c.version == 0 {
				// A damaged journal keeps its readable prefix.
				_, err := readRestored(t, dir, recorded.Node, recorded.Genesis, func(Record) error { return nil })
				if !c.want(err) {
					t.Fatal(err)
				}
				return
			}
			if err := refuse(t, dir, recorded.Node, recorded.Genesis); !c.want(err) {
				t.Fatal(err)
			}
		})
	}
}

// refuse returns the error of an import that must give no record and no count.
func refuse(t *testing.T, dir, node, genesis string) error {
	t.Helper()
	stats, err := readRestored(t, dir, node, genesis, func(r Record) error {
		t.Fatal("record of a refused journal", r)
		return nil
	})
	if err == nil || !reflect.DeepEqual(stats, Stats{}) {
		t.Fatalf("%+v %v", stats, err)
	}
	return err
}

func readRestored(t *testing.T, dir, node, genesis string, emit func(Record) error) (Stats, error) {
	t.Helper()
	input := Input{ID: "restored", Kind: "journal", Node: node, Path: dir}
	summary, err := Fingerprint(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	return Read(context.Background(), Prepared{Input: input, Summary: summary}, restoretest.ChainID, genesis, emit)
}
