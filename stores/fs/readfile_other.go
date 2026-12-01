//go:build !windows

package fs

import "os"

// readFile is os.ReadFile. Unix lets another handle delete or replace a
// file while it's open, so nothing more is needed here. See
// readfile_windows.go.
func readFile(name string) ([]byte, error) { return os.ReadFile(name) }
