//go:build windows

package fs

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// readFile reads a record file the way os.ReadFile does, but opens it with
// FILE_SHARE_DELETE. Go's own open leaves that flag out, so on Windows a
// delete from another handle failed with a sharing violation while any list
// held the file open (issues 570 and 579).
//
// A file deleted while another handle holds it open stays in the directory
// as "delete pending" until that handle closes, unless the volume uses POSIX
// delete semantics. Opening it then fails with ERROR_ACCESS_DENIED. readFile
// reports that case as not-exist, so callers skip the file as they skip one
// that vanished between the directory read and the open.
func readFile(name string) ([]byte, error) {
	f, err := openShared(name, syscall.GENERIC_READ)
	if err != nil {
		if errors.Is(err, syscall.ERROR_ACCESS_DENIED) && gone(name) {
			return nil, &os.PathError{Op: "open", Path: name, Err: syscall.ERROR_FILE_NOT_FOUND}
		}
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// gone reports whether name is pending deletion or already deleted. An
// open with no access rights skips the file's ACL, so a file that refuses
// it is pending deletion rather than unreadable by this user. The last
// handle on it may close between the two opens, and then it is not found.
func gone(name string) bool {
	f, err := openShared(name, 0)
	if err != nil {
		return errors.Is(err, syscall.ERROR_ACCESS_DENIED) || os.IsNotExist(err)
	}
	f.Close()
	return false
}

// openShared opens name with the given access and lets other handles read,
// write or delete it meanwhile.
func openShared(name string, access uint32) (*os.File, error) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	h, err := syscall.CreateFile(p, access,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	return os.NewFile(uintptr(h), name), nil
}
