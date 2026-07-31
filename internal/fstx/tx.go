package fstx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const (
	// dirMode is the owner-only permission every directory fstx creates uses:
	// the setup tree, staging directories, and the root itself when this
	// package creates it.
	dirMode = 0o700
	// fileMode is the owner-only permission the transaction lock file uses.
	fileMode = 0o600
)

// Tx is one exclusive filesystem transaction against a local Qunerve root's
// .qunerve/setup/ tree, or, when begun with BeginNewRoot, against a root
// that does not exist yet. It is not safe for concurrent use by more than
// one goroutine; a Tx represents a single caller's sequence of
// stage-then-publish steps.
type Tx struct {
	root    string
	setup   string
	staging string
	lock    *os.File

	// newRoot marks a transaction that creates a root rather than locking an
	// existing one, so lock is nil and staging sits beside root rather than
	// inside it. published records that the creating rename succeeded, which
	// is what tells Close whether staging still needs removing.
	newRoot   bool
	published bool
}

// Begin acquires the exclusive transaction lock for root and returns a Tx
// used to stage and publish changes beneath root. If root, root/.qunerve, or
// root/.qunerve/setup do not yet exist, Begin creates them; concurrent
// callers racing to create the same root converge on the same directories
// through idempotent, symlink-checked creation and then serialize on the
// lock file itself, so at most one Begin proceeds past the lock at a time
// regardless of whether root existed beforehand.
//
// Begin sweeps any staging entries left behind by an interrupted prior
// transaction before returning, since only the lock holder can have been
// mid-transaction and anything left in staging/ must be orphaned. The
// caller must call Close exactly once, typically deferred, to release the
// lock; Close does not itself undo unpublished work — a Tx that never calls
// Publish simply leaves its staged content to be swept by the next Begin.
func Begin(root string) (*Tx, error) {
	if err := ensureOwnedDir(root, dirMode); err != nil {
		return nil, err
	}
	setup := filepath.Join(root, ".qunerve")
	if err := ensureOwnedDir(setup, dirMode); err != nil {
		return nil, err
	}
	setup = filepath.Join(setup, "setup")
	if err := ensureOwnedDir(setup, dirMode); err != nil {
		return nil, err
	}
	staging := filepath.Join(setup, "staging")
	if err := ensureOwnedDir(staging, dirMode); err != nil {
		return nil, err
	}

	lockPath := filepath.Join(setup, "lock")
	lock, err := openOwnedFile(lockPath, os.O_CREATE|os.O_RDWR, fileMode)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		lock.Close() //nolint:errcheck // already failing; nothing left to flush
		return nil, fmt.Errorf("lock %s: %w", lockPath, err)
	}

	tx := &Tx{root: root, setup: setup, staging: staging, lock: lock}
	if err := tx.sweepStaging(); err != nil {
		tx.Close() //nolint:errcheck // returning the sweep error; nothing more to report
		return nil, err
	}
	return tx, nil
}

// Close releases the transaction lock. It is safe to call after every
// Publish has already completed; it performs no other cleanup.
//
// A Tx begun with BeginNewRoot holds no lock. Close instead removes the
// staging directory RootStagingDir returned, unless PublishRoot already
// renamed it into place, so an abandoned new-root transaction leaves
// nothing beside root.
func (tx *Tx) Close() error {
	if tx.newRoot {
		if !tx.published {
			os.RemoveAll(tx.staging) //nolint:errcheck // best-effort cleanup; the transaction is already ending
		}
		return nil
	}
	syscall.Flock(int(tx.lock.Fd()), syscall.LOCK_UN) //nolint:errcheck // released by Close regardless
	return tx.lock.Close()
}

// Root returns the Qunerve root directory this transaction is locked
// against.
func (tx *Tx) Root() string { return tx.root }

// sweepStaging removes every entry directly beneath staging/. It runs while
// the transaction lock is held, so any entry present is orphaned residue
// from a transaction that was interrupted before it published or cleaned up
// its own staging directory.
func (tx *Tx) sweepStaging() error {
	entries, err := os.ReadDir(tx.staging)
	if err != nil {
		return fmt.Errorf("read %s: %w", tx.staging, err)
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(tx.staging, e.Name())); err != nil {
			return fmt.Errorf("remove orphaned staging entry %s: %w", e.Name(), err)
		}
	}
	return nil
}

// ensureOwnedDir creates path as a directory with mode if it does not exist,
// and otherwise verifies the existing object is a real directory rather than
// a symlink or another substituted type. It never follows a symlink at path.
func ensureOwnedDir(path string, mode os.FileMode) error {
	if err := os.Mkdir(path, mode); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create %s: %w", path, err)
		}
		info, lerr := os.Lstat(path)
		if lerr != nil {
			return fmt.Errorf("inspect %s: %w", path, lerr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink; refusing to use it as a transaction-owned directory", path)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s exists and is not a directory", path)
		}
	}
	return nil
}

// openOwnedFile opens path with flag and mode after confirming path is not a
// symlink, so a substituted path component cannot redirect the open call.
func openOwnedFile(path string, flag int, mode os.FileMode) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%s is a symlink; refusing to open it", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect %s: %w", path, err)
	}
	f, err := os.OpenFile(path, flag, mode)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return f, nil
}
