//go:build !linux && !windows

package securefile

// renameNoReplace has no atomic no-replace primitive on this platform.
func renameNoReplace(oldpath, newpath string) error {
	return renameUnlessExists(oldpath, newpath)
}
