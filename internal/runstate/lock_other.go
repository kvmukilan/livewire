//go:build !windows

package runstate

import (
	"golang.org/x/sys/unix"
	"os"
)

func lockFile(f *os.File) error   { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
func unlockFile(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_UN) }

// removeBeforeUnlock reports whether an open, locked state file can be
// removed, so an unused run can be discarded before its lock is released.
const removeBeforeUnlock = true
