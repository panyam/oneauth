//go:build windows

package fs

import (
	"io"
	"os"
	"syscall"
)

// readFile reads a record file the way os.ReadFile does, but opens it with
// FILE_SHARE_DELETE. Go's own open leaves that flag out, so on Windows a
// delete or a replace from another handle fails with a sharing violation
// while any list holds the file open (issues 570 and 579). With the flag,
// removes and renames behave as they do on Unix.
func readFile(name string) ([]byte, error) {
	f, err := openShared(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// openShared opens name for reading and lets other handles read, write,
// delete or rename it meanwhile.
func openShared(name string) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	h, err := syscall.CreateFile(p, syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	return os.NewFile(uintptr(h), name), nil
}
