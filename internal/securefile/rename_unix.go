//go:build !windows

package securefile

import (
	"errors"
	"os"
)

// renameUnlessExists is the fallback where no atomic no-replace rename exists.
// It refuses an existing target, but a target created between the check and
// the rename can still be replaced.
func renameUnlessExists(oldpath, newpath string) error {
	if _, err := os.Lstat(newpath); err == nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: os.ErrExist}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(oldpath, newpath)
}
