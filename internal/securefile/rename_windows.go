package securefile

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// renameNoReplace moves oldpath to newpath and fails if newpath exists.
// os.Rename cannot be used: on Windows it passes MOVEFILE_REPLACE_EXISTING.
// MoveFileEx without that flag fails with ERROR_ALREADY_EXISTS instead, which
// errors.Is reports as os.ErrExist.
func renameNoReplace(oldpath, newpath string) error {
	if err := moveFileNoReplace(oldpath, newpath); err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	return nil
}

func moveFileNoReplace(oldpath, newpath string) error {
	from, err := longPath(oldpath)
	if err != nil {
		return err
	}
	to, err := longPath(newpath)
	if err != nil {
		return err
	}
	from16, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	to16, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(from16, to16, 0)
}

// longPath mirrors os.fixLongPath, which os.Link and os.Rename apply but a
// direct MoveFileEx call does not: unless long paths are enabled system-wide
// (off by default), Win32 file APIs reject paths of 248 characters or more
// that lack the \\?\ prefix. Such paths are made absolute and prefixed.
func longPath(path string) (string, error) {
	const maxShortPath = 248
	if strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\\.\`) {
		return path, nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if len(abs) < maxShortPath {
		return path, nil
	}
	if strings.HasPrefix(abs, `\\`) {
		// UNC path \\server\share\... becomes \\?\UNC\server\share\...
		return `\\?\UNC\` + abs[2:], nil
	}
	return `\\?\` + abs, nil
}
