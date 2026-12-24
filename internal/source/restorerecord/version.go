// Package restorerecord tells a restore record of a later version from a
// damaged record. The journal reader refuses both with the same error.
package restorerecord

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"

	"github.com/0xmhha/wbft/codec/rlp"
	"github.com/0xmhha/wbft/consensus/wal"
	"github.com/0xmhha/wbft/observe/journal"
)

// Issue names an unknown version in plans and source checks.
const Issue = "unknown_restore_record_version"

// ErrVersion refuses a journal whose restore record has a later version than
// this analyzer knows. The journal is not damaged.
var ErrVersion = errors.New("journal has a restore record of an unknown version")

// Check returns ErrVersion if err, which a journal reader of directory
// returned at a position, refuses a restore record of an unknown version.
// Every other err, also nil, is returned unchanged.
func Check(directory string, at wal.Position, err error) error {
	if errors.Is(err, journal.ErrRecord) && later(directory, at) {
		return ErrVersion
	}
	return err
}

// later reads the version from the frame, whose checksum the reader verified.
func later(directory string, at wal.Position) bool {
	file, err := os.OpenInRoot(directory, fmt.Sprintf("%020d.wal", at.Segment))
	if err != nil {
		return false
	}
	defer file.Close()
	// Length and checksum, then the format and the kind of the record.
	var head [10]byte
	if _, err := file.ReadAt(head[:], at.Offset); err != nil || head[8] != journal.Format || journal.Kind(head[9]) != journal.KindRestore {
		return false
	}
	size := int64(binary.BigEndian.Uint32(head[:4])) - 2
	if size < 0 || size > wal.MaxRecordBytes {
		return false
	}
	body := make([]byte, size)
	if _, err := file.ReadAt(body, at.Offset+int64(len(head))); err != nil {
		return false
	}
	// A later version may have other fields, but it starts as every version:
	// the format, the sequence number, then the source with its version.
	var record, source []rlp.RawValue
	var format, version uint64
	return rlp.DecodeStrict(body, &record) == nil && len(record) >= 3 &&
		rlp.DecodeStrict(record[0], &format) == nil && format == journal.Format &&
		rlp.DecodeStrict(record[2], &source) == nil && len(source) > 0 &&
		rlp.DecodeStrict(source[0], &version) == nil && version > journal.RestoreRunsSourceVersion
}
