package broker

import (
	"fmt"
	"os"
	"syscall"

	"github.com/qunerve/qunerve/internal/security/layout"
)

// Lock acquires an exclusive, cross-process lock on ws's project so a
// command can discover and lock the project for the duration of its own
// operation. It is held for the duration of one `broker start`/`stop`/
// `restart` invocation's own rendering, identity recording, claiming, bootstrap,
// and final-readiness sequence, not for the lifetime of the running
// broker child itself: the caller releases it (call the returned
// unlock) once its own CLI-level sequence finishes, success or failure,
// so that a concurrent start/stop/restart against the same project can
// never interleave with this one, but a long-lived running broker never
// holds it open.
func Lock(ws Workspace) (unlock func() error, err error) {
	if err := os.MkdirAll(ws.BrokerDir(), layout.DirMode); err != nil {
		return nil, fmt.Errorf("create %s: %w", ws.BrokerDir(), err)
	}
	path := ws.LockPath()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %s: %w", path, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close() //nolint:errcheck // already failing; nothing left to flush
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return func() error {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN) //nolint:errcheck // released by f.Close() regardless
		return f.Close()
	}, nil
}
