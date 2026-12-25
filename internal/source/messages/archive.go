package messages

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// ArchivedFile binds a local, private object to its original file name.
// Only these references cross the persistence boundary, never file bytes.
type ArchivedFile struct {
	Name   string
	SHA256 string
	Bytes  int64
	Path   string
}

const maxArchiveBytes int64 = 16 << 30
const maxArchiveFile int64 = 256 << 20

// Files wait under a pending name until one barrier covers their batch. The
// bounds limit what a killed process can leave behind.
var maxBatchFiles = 1000

const maxBatchBytes int64 = 256 << 20
const pendingPrefix = ".pending-"

// barrier makes everything that flushFile handed to the drive before it
// durable, and the entries of the directory f with it.
var barrier = func(f *os.File) error { return f.Sync() }

// Archive retains fingerprinted input files as immutable SHA256 objects.
// An existing object must verify; corrupted objects are never overwritten.
func Archive(ctx context.Context, directory string, plan []Prepared) (map[string][]ArchivedFile, error) {
	abs, err := filepath.Abs(directory)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(abs, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(abs)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("input storage must be a private directory")
	}
	dst, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	defer dst.Close()
	var total int64
	for _, p := range plan {
		for _, f := range p.Summary.Files {
			if f.Bytes < 0 || f.Bytes > maxArchiveFile || total > maxArchiveBytes-f.Bytes || !shaPattern.MatchString(f.SHA256) {
				return nil, errors.New("input storage bounds exceeded")
			}
			total += f.Bytes
		}
	}
	dir, err := dst.Open(".")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	a := &archiver{dst: dst, dir: dir, known: map[string]bool{}}
	defer a.discard()
	out := make(map[string][]ArchivedFile, len(plan))
	for _, p := range plan {
		src, err := os.OpenRoot(p.Input.Path)
		if err != nil {
			return nil, err
		}
		files, err := a.input(ctx, src, abs, p.Summary.Files)
		src.Close()
		if err != nil {
			return nil, err
		}
		out[p.Input.ID] = files
	}
	if err = a.publish(ctx); err != nil {
		return nil, err
	}
	// Persist directory entries before committing their database references.
	if err = barrier(dir); err != nil {
		return nil, err
	}
	return out, nil
}

// archiver writes the files of one Archive call. Content that is already
// retained, or that another input of the call holds too, is written once.
type archiver struct {
	dst     *os.Root
	dir     *os.File
	known   map[string]bool // the SHA256 of pending and of verified objects
	pending []pendingFile
	bytes   int64 // of the pending files
}

type pendingFile struct {
	name string
	file File
}

func (a *archiver) input(ctx context.Context, src *os.Root, directory string, files []File) ([]ArchivedFile, error) {
	out := make([]ArchivedFile, 0, len(files))
	for _, f := range files {
		if err := a.add(ctx, src, f); err != nil {
			return nil, err
		}
		out = append(out, ArchivedFile{f.Name, f.SHA256, f.Bytes, filepath.Join(directory, f.SHA256)})
	}
	return out, nil
}

// add checks one source file and writes its content under a pending name
// unless the directory or an earlier file of the call holds it.
func (a *archiver) add(ctx context.Context, src *os.Root, f File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Recheck the source even when an identical object is already retained.
	info, err := src.Lstat(f.Name)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("input storage source is not regular")
	}
	in, err := src.Open(f.Name)
	if err != nil {
		return err
	}
	defer in.Close()
	if info, err = in.Stat(); err != nil || !info.Mode().IsRegular() || info.Size() != f.Bytes {
		return errors.New("input storage source changed")
	}
	if !a.known[f.SHA256] {
		if _, err = a.dst.Lstat(f.SHA256); errors.Is(err, os.ErrNotExist) {
			return a.write(ctx, in, f)
		}
		if err != nil {
			return err
		}
		if err = a.verify(ctx, f); err != nil {
			return err
		}
		a.known[f.SHA256] = true
	}
	return copySource(ctx, io.Discard, in, f)
}

func (a *archiver) write(ctx context.Context, in io.Reader, f File) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	name := pendingPrefix + hex.EncodeToString(nonce[:])
	writer, err := a.dst.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	a.pending = append(a.pending, pendingFile{name, f})
	err = copySource(ctx, writer, in, f)
	if err == nil {
		err = flushFile(writer)
	}
	closeErr := writer.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	a.known[f.SHA256] = true
	a.bytes += f.Bytes
	if len(a.pending) >= maxBatchFiles || a.bytes >= maxBatchBytes {
		return a.publish(ctx)
	}
	return nil
}

// publish gives the pending files their names. No object has its name before
// its content is durable, so an interrupted call leaves whole objects only.
func (a *archiver) publish(ctx context.Context) error {
	if len(a.pending) == 0 {
		return nil
	}
	if err := barrier(a.dir); err != nil {
		return err
	}
	for len(a.pending) > 0 {
		p := a.pending[len(a.pending)-1]
		// Link publishes without replacing a concurrent or existing object.
		if err := a.dst.Link(p.name, p.file.SHA256); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		if err := a.verify(ctx, p.file); err != nil {
			return err
		}
		a.pending = a.pending[:len(a.pending)-1]
		if err := a.dst.Remove(p.name); err != nil {
			return err
		}
	}
	a.bytes = 0
	return nil
}

// discard removes what was written and not published.
func (a *archiver) discard() {
	for _, p := range a.pending {
		_ = a.dst.Remove(p.name)
	}
}

// verify reads an object back: private, regular and of its fingerprint.
func (a *archiver) verify(ctx context.Context, f File) error {
	info, err := a.dst.Lstat(f.SHA256)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() != f.Bytes {
		return errors.New("input storage object is not a private regular file")
	}
	object, err := a.dst.Open(f.SHA256)
	if err != nil {
		return err
	}
	defer object.Close()
	h := sha256.New()
	n, err := copyArchive(ctx, h, io.LimitReader(object, f.Bytes+1))
	if err != nil {
		return err
	}
	if n != f.Bytes || hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		return errors.New("input storage object fingerprint mismatch")
	}
	return nil
}

// copySource copies a source file and checks its fingerprint.
func copySource(ctx context.Context, dst io.Writer, in io.Reader, f File) error {
	h := sha256.New()
	n, err := copyArchive(ctx, io.MultiWriter(dst, h), io.LimitReader(in, f.Bytes+1))
	if err == nil && (n != f.Bytes || hex.EncodeToString(h.Sum(nil)) != f.SHA256) {
		err = errors.New("input storage source fingerprint mismatch")
	}
	return err
}

func copyArchive(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 64<<10)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, err := src.Read(buf)
		if n > 0 {
			written, e := dst.Write(buf[:n])
			total += int64(written)
			if e != nil {
				return total, e
			}
			if written != n {
				return total, io.ErrShortWrite
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}
