package securefile

import (
	"os"

	"golang.org/x/sys/windows"
)

// renameNoReplace moves oldpath to newpath and fails if newpath exists.
// os.Rename cannot be used: on Windows it passes MOVEFILE_REPLACE_EXISTING.
// MoveFileEx without that flag fails with ERROR_ALREADY_EXISTS instead, which
// errors.Is reports as os.ErrExist.
func renameNoReplace(oldpath, newpath string) error {
	from, err := windows.UTF16PtrFromString(oldpath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	to, err := windows.UTF16PtrFromString(newpath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	if err := windows.MoveFileEx(from, to, 0); err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	return nil
}
