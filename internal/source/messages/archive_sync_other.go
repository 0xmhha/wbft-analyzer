//go:build !darwin

package messages

import "os"

// flushFile makes the content of f durable.
func flushFile(f *os.File) error { return f.Sync() }
