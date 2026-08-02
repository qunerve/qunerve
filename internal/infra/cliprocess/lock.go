package cliprocess

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockPath is id's dedicated lock file. It lives beside the instance
// directory so it survives deregistration and replacement generations.
func lockPath(base, id string) string {
	return filepath.Join(base, "."+id+".lock")
}

// withLock serializes every check-then-act operation for id across processes.
func withLock(base, id string, fn func() error) error {
	lp := lockPath(base, id)
	f, err := os.OpenFile(lp, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open lock file %s: %w", lp, err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock %s: %w", lp, err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck // released by f.Close() regardless
	return fn()
}
