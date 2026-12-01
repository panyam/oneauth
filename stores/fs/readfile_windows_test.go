//go:build windows

package fs

import (
	"os"
	"path/filepath"
	"testing"
)

// A list holding a record open must not block another handle's delete or
// replace of it (issues 570 and 579).
func TestSharedOpen_AllowsRemoveAndRename(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rec.json")
	if err := os.WriteFile(path, []byte(`{"a":1}`), 0600); err != nil {
		t.Fatal(err)
	}

	f, err := openShared(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeAtomicFile(path, []byte(`{"a":2}`)); err != nil {
		t.Errorf("replace while open: %v", err)
	}
	if err := os.Remove(path); err != nil {
		t.Errorf("remove while open: %v", err)
	}
	f.Close()

	if _, err := readFile(path); !os.IsNotExist(err) {
		t.Errorf("readFile after remove: want not-exist, got %v", err)
	}
}
