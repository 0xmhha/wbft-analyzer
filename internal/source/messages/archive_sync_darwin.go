package messages

import (
	"errors"
	"os"
	"syscall"
)

// flushFile hands the content of f to the drive. fsync(2) does not make the
// drive empty its own buffer on this system, and File.Sync does so for every
// call (F_FULLFSYNC), which costs many times more. The barrier of the batch
// does it once for all files.
func flushFile(f *os.File) error {
	for {
		if err := syscall.Fsync(int(f.Fd())); !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}
