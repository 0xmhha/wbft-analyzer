package messages

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func archivePlan(t *testing.T) Prepared {
	t.Helper()
	data := []byte("synthetic journal input; never a real capture")
	dir := t.TempDir()
	name := "00000000000000000000.wal"
	if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(data)
	return Prepared{Input: Input{ID: "journal", Kind: "journal", Path: dir}, Summary: Summary{Files: []File{{Name: name, Bytes: int64(len(data)), SHA256: hex.EncodeToString(h[:])}}}}
}

func TestArchiveVerifiedObjectsAndConcurrentRetry(t *testing.T) {
	p := archivePlan(t)
	dir := filepath.Join(t.TempDir(), "inputs")
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := Archive(context.Background(), dir, []Prepared{p})
			if err != nil || len(got["journal"]) != 1 {
				t.Error(got, err)
				return
			}
			f := got["journal"][0]
			if f.SHA256 != p.Summary.Files[0].SHA256 || f.Path != filepath.Join(dir, f.SHA256) {
				t.Error(f)
			}
		}()
	}
	wg.Wait()
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatal(entries, err)
	}
	path := filepath.Join(dir, p.Summary.Files[0].SHA256)
	if err = os.WriteFile(path, make([]byte, p.Summary.Files[0].Bytes), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = Archive(context.Background(), dir, []Prepared{p}); err == nil {
		t.Fatal("corrupt object reused")
	}
	b, _ := os.ReadFile(path)
	if len(b) != int(p.Summary.Files[0].Bytes) || string(b) != string(make([]byte, len(b))) {
		t.Fatal("corrupt object overwritten")
	}
}

func TestArchiveRefusesChangedSourceLinksAndBounds(t *testing.T) {
	p := archivePlan(t)
	dir := filepath.Join(t.TempDir(), "inputs")
	f := p.Summary.Files[0]
	source := filepath.Join(p.Input.Path, f.Name)
	if err := os.WriteFile(source, make([]byte, f.Bytes), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Archive(context.Background(), dir, []Prepared{p}); err == nil {
		t.Fatal("changed source accepted")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatal("unverified object published", entries)
	}
	p = archivePlan(t)
	if err := os.Symlink(filepath.Join(p.Input.Path, f.Name), filepath.Join(dir, f.SHA256)); err != nil {
		t.Fatal(err)
	}
	if _, err := Archive(context.Background(), dir, []Prepared{p}); err == nil {
		t.Fatal("symlink object accepted")
	}
	p.Summary.Files[0].Bytes = maxArchiveFile + 1
	if _, err := Archive(context.Background(), filepath.Join(t.TempDir(), "inputs"), []Prepared{p}); err == nil {
		t.Fatal("oversized source accepted")
	}
	p = archivePlan(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Archive(ctx, filepath.Join(t.TempDir(), "inputs"), []Prepared{p}); err != context.Canceled {
		t.Fatal(err)
	}
	public := t.TempDir()
	if err := os.Chmod(public, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Archive(context.Background(), public, []Prepared{p}); err == nil {
		t.Fatal("public directory accepted")
	}
}

// sharedPlan is a plan of several inputs whose files hold the same payloads,
// as the frame dumps of nodes of one network do.
func sharedPlan(t *testing.T, inputs, files int) []Prepared {
	t.Helper()
	var plan []Prepared
	for i := range inputs {
		dir := t.TempDir()
		p := Prepared{Input: Input{ID: fmt.Sprintf("frames-%d", i), Kind: "frames", Path: dir}}
		for f := range files {
			data := []byte(fmt.Sprintf("synthetic payload %d", f))
			h := sha256.Sum256(data)
			name := hex.EncodeToString(h[:])
			if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
				t.Fatal(err)
			}
			p.Summary.Files = append(p.Summary.Files, File{Name: name, Bytes: int64(len(data)), SHA256: name})
		}
		plan = append(plan, p)
	}
	return plan
}

// watchBarriers counts the barriers and calls check at each of them with the
// names in the directory at that moment.
func watchBarriers(t *testing.T, dir string, check func(n int, names []string) error) *int {
	t.Helper()
	n, original := 0, barrier
	barrier = func(f *os.File) error {
		n++
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		if err := check(n, names); err != nil {
			return err
		}
		return original(f)
	}
	t.Cleanup(func() { barrier = original })
	return &n
}

func names(t *testing.T, dir string) (objects, pending int) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), pendingPrefix) {
			pending++
		} else {
			objects++
		}
	}
	return objects, pending
}

// One barrier covers the files of a batch and one the directory, and a payload
// that several inputs hold is written once.
func TestArchiveSyncsOncePerBatch(t *testing.T) {
	plan := sharedPlan(t, 3, 40)
	dir := filepath.Join(t.TempDir(), "inputs")
	largest := 0
	count := watchBarriers(t, dir, func(_ int, names []string) error {
		largest = max(largest, len(names))
		return nil
	})
	got, err := Archive(context.Background(), dir, plan)
	if err != nil {
		t.Fatal(err)
	}
	if *count != 2 || largest != 40 {
		t.Fatalf("%d barriers and at most %d files in the directory, want 2 and 40", *count, largest)
	}
	for _, p := range plan {
		if len(got[p.Input.ID]) != 40 {
			t.Fatal(p.Input.ID, len(got[p.Input.ID]))
		}
		for i, f := range got[p.Input.ID] {
			want, _ := os.ReadFile(filepath.Join(p.Input.Path, p.Summary.Files[i].Name))
			if b, err := os.ReadFile(f.Path); err != nil || string(b) != string(want) || f.SHA256 != p.Summary.Files[i].SHA256 {
				t.Fatal(f, err)
			}
		}
	}
	if objects, pending := names(t, dir); objects != 40 || pending != 0 {
		t.Fatal(objects, pending)
	}
	// Retained content is verified, not written again: only the directory is synced.
	*count = 0
	if _, err = Archive(context.Background(), dir, plan); err != nil || *count != 1 {
		t.Fatal(err, *count)
	}
}

// An object gets its name only after the barrier of its batch. An archive that
// stops before it leaves no object, and one that stops later leaves whole ones.
func TestArchiveInterruptedLeavesNoUnsyncedObject(t *testing.T) {
	original := maxBatchFiles
	maxBatchFiles = 8
	t.Cleanup(func() { maxBatchFiles = original })
	files := maxBatchFiles + 3
	published := map[int]int{1: 0, 2: maxBatchFiles, 3: files} // at each barrier
	for stopAt := 1; stopAt <= 3; stopAt++ {
		t.Run(fmt.Sprintf("barrier %d", stopAt), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "inputs")
			stop := errors.New("interrupted")
			watchBarriers(t, dir, func(n int, names []string) error {
				objects := 0
				for _, name := range names {
					if !strings.HasPrefix(name, pendingPrefix) {
						objects++
					}
				}
				if objects != published[n] {
					t.Errorf("%d objects have their name at barrier %d, want %d", objects, n, published[n])
				}
				if n == stopAt {
					return stop
				}
				return nil
			})
			if got, err := Archive(context.Background(), dir, sharedPlan(t, 1, files)); !errors.Is(err, stop) || got != nil {
				t.Fatalf("%v, %d inputs", err, len(got))
			}
			if objects, pending := names(t, dir); objects != published[stopAt] || pending != 0 {
				t.Fatalf("%d objects and %d pending files", objects, pending)
			}
		})
	}
}

func TestArchiveChecksEverySourceOfSharedContent(t *testing.T) {
	plan := sharedPlan(t, 2, 3)
	f := plan[1].Summary.Files[1]
	if err := os.WriteFile(filepath.Join(plan[1].Input.Path, f.Name), make([]byte, f.Bytes), 0600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "inputs")
	if _, err := Archive(context.Background(), dir, plan); err == nil {
		t.Fatal("changed copy of shared content accepted")
	}
	if objects, pending := names(t, dir); objects != 0 || pending != 0 {
		t.Fatal(objects, pending)
	}
}
