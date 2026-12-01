//go:build windows

package fs

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A list holding a record open must not block another handle's delete of
// it, and a read of the deleted file while that handle is still open
// reports not-exist (issues 570 and 579).
func TestSharedOpen_AllowsRemove(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rec.json")
	if err := os.WriteFile(path, []byte(`{"a":1}`), 0600); err != nil {
		t.Fatal(err)
	}

	f, err := openShared(path, syscall.GENERIC_READ)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Remove(path); err != nil {
		t.Fatalf("remove while open: %v", err)
	}
	if _, err := readFile(path); !os.IsNotExist(err) {
		t.Errorf("readFile of a removed file still held open: want not-exist, got %v", err)
	}
}
