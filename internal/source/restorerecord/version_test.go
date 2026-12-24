package restorerecord_test

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/0xmhha/wbft-analyzer/internal/source/restorerecord"
	"github.com/0xmhha/wbft-analyzer/internal/source/restoretest"
	"github.com/0xmhha/wbft/codec/rlp"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/observe/journal"
)

// refusal returns the first error of a journal reader and its position.
func refusal(t *testing.T, dir string) (wal.Position, error) {
	t.Helper()
	reader, err := journal.OpenReader(nil, dir)
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, at, err := reader.NextAt(); err != nil {
			return at, err
		}
	}
}

func TestOnlyALaterVersionIsUnknown(t *testing.T) {
	for name, c := range map[string]struct {
		change func(dir string)
		later  bool
	}{
		"known versions":          {func(string) {}, false},
		"next version":            {func(dir string) { restoretest.SetLastVersion(t, dir, 3) }, true},
		"next version, longer":    {func(dir string) { restoretest.SetLastVersion(t, dir, 3, 7, 8) }, true},
		"last version":            {func(dir string) { restoretest.SetLastVersion(t, dir, 1<<64-1) }, true},
		"no version":              {func(dir string) { restoretest.SetLastVersion(t, dir, 0) }, false},
		"known version, longer":   {func(dir string) { restoretest.SetLastVersion(t, dir, 2, 7) }, false},
		"later version, bad data": {func(dir string) { restoretest.SetLastVersion(t, dir, 3); damageLast(t, dir) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := restoretest.Record(t, restoretest.Options{LostBlock: true}).Dir
			c.change(dir)
			at, err := refusal(t, dir)
			got := restorerecord.Check(dir, at, err)
			if errors.Is(got, restorerecord.ErrVersion) != c.later || !c.later && got != err {
				t.Fatalf("%v, reader %v", got, err)
			}
			if name == "known versions" && got != io.EOF {
				t.Fatal(got)
			}
			// The same place with another cause, and another place.
			if c.later {
				if got := restorerecord.Check(dir, at, io.ErrUnexpectedEOF); got != io.ErrUnexpectedEOF {
					t.Fatal(got)
				}
				if got := restorerecord.Check(dir, at, nil); got != nil {
					t.Fatal(got)
				}
				if got := restorerecord.Check(dir, wal.Position{Segment: at.Segment}, err); got != err {
					t.Fatal(got)
				}
				if got := restorerecord.Check(t.TempDir(), at, err); got != err {
					t.Fatal(got)
				}
			}
		})
	}
}

// Another record kind or frame format can have the same bytes.
func TestOnlyARestoreRecordHasTheVersion(t *testing.T) {
	body, err := rlp.Encode([]any{uint64(journal.Format), uint64(1), []uint64{3}})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		record wal.Record
		later  bool
	}{
		"restore record": {wal.Record{Format: journal.Format, Kind: uint8(journal.KindRestore), Body: body}, true},
		"other record":   {wal.Record{Format: journal.Format, Kind: uint8(journal.KindWALRead), Body: body}, false},
		"other format":   {wal.Record{Format: journal.Format + 1, Kind: uint8(journal.KindRestore), Body: body}, false},
		"empty record":   {wal.Record{Format: journal.Format, Kind: uint8(journal.KindRestore)}, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			log, _, err := wal.OpenOS(dir, wal.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := log.AppendSync(c.record); err != nil {
				t.Fatal(err)
			}
			if err := log.Close(); err != nil {
				t.Fatal(err)
			}
			at, err := refusal(t, dir)
			if !errors.Is(err, journal.ErrRecord) || errors.Is(restorerecord.Check(dir, at, err), restorerecord.ErrVersion) != c.later {
				t.Fatal(err)
			}
		})
	}
}

// damageLast flips a bit in the last restore record; its checksum fails.
func damageLast(t *testing.T, dir string) {
	t.Helper()
	at, _ := refusal(t, dir)
	path := filepath.Join(dir, fmt.Sprintf("%020d.wal", at.Segment))
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	file[at.Offset+40] ^= 1
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatal(err)
	}
}
