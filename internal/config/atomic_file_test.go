package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestAtomicWriteFileReplacesExisting(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	if err := writeFileAtomically(path, []byte(`{"v":1}`), 0600); err != nil {
		t.Fatal(err)
	}
	// Replacing an existing file must succeed (MoveFileEx/os.Rename path).
	if err := writeFileAtomically(path, []byte(`{"v":2}`), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != `{"v":2}` {
		t.Fatalf("content = %s", data)
	}
}

func TestAtomicWriteFileMode0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode bits are not authoritative on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.json")
	if err := writeFileAtomically(path, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0600 {
		t.Fatalf("mode = %o, want 600", got)
	}
}

func TestAtomicWriteFileConcurrentWriters(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "outbounds.json")

	// Keep concurrency meaningful but bounded: on Windows, rapid MoveFileEx
	// replaces can transiently hit sharing locks (AV/indexer) beyond the
	// bounded retry window in replaceFile.
	const writers = 4
	const writesPerWriter = 15
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < writesPerWriter; i++ {
				payload := fmt.Sprintf(`{"writer":%d,"seq":%d}`, id, i)
				if err := writeFileAtomically(path, []byte(payload), 0600); err != nil {
					errs <- err
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent write failed: %v", err)
	}

	// Final content must be one complete payload from some writer — never a
	// torn mix of two writes.
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.HasPrefix(s, `{"writer":`) || !strings.HasSuffix(s, `}`) {
		t.Fatalf("torn content: %q", s)
	}
}

func TestAtomicWriteFileNoTempLeftovers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sub", "ports.json")
	for i := 0; i < 10; i++ {
		if err := writeFileAtomically(path, []byte(fmt.Sprintf("%d", i)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	var leftovers []string
	if err := filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && strings.HasSuffix(p, ".tmp") {
			leftovers = append(leftovers, p)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(leftovers) > 0 {
		t.Fatalf("temp files left behind: %v", leftovers)
	}
}
