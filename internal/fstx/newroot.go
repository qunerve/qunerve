package fstx

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ErrRootAlreadyExists reports that root exists, either because it already
// did when BeginNewRoot was called or because a concurrent transaction
// published it first. The caller should compose with the now-existing root
// through Begin rather than treating this as a failure.
var ErrRootAlreadyExists = errors.New("qunerve root already exists")

// BeginNewRoot begins a transaction that creates an entirely new Qunerve
// root at root, which must not already exist. It stages root's complete
// initial content — .qunerve/ and whatever the caller adds beneath
// RootStagingDir — in a hidden directory beside root, and reveals all of it
// with one rename when the caller calls PublishRoot. A failure, or a Close
// before PublishRoot, removes the staging directory entirely, so root never
// appears on disk from a transaction that did not complete.
//
// A new root cannot hold the lock Begin uses, since root/.qunerve/setup/lock
// cannot exist before root does, and this package will not leave lock state
// in the application directory that happens to contain root. Mutual
// exclusion instead comes from the publishing rename itself: a staged root
// always contains at least .qunerve/, and renaming a directory onto an
// existing non-empty directory fails rather than replacing it. Concurrent
// creators therefore all stage independently, exactly one rename succeeds,
// and every loser reports ErrRootAlreadyExists.
func BeginNewRoot(root string) (*Tx, error) {
	if _, err := os.Lstat(root); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrRootAlreadyExists, root)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect %s: %w", root, err)
	}

	parent := filepath.Dir(root)
	staging, err := os.MkdirTemp(parent, "."+filepath.Base(root)+".staging-")
	if err != nil {
		return nil, fmt.Errorf("create staging directory for %s: %w", root, err)
	}
	if err := os.Chmod(staging, dirMode); err != nil {
		os.RemoveAll(staging) //nolint:errcheck // best-effort cleanup after the chmod failure below
		return nil, fmt.Errorf("restrict staging directory %s: %w", staging, err)
	}
	if err := os.Mkdir(filepath.Join(staging, ".qunerve"), dirMode); err != nil {
		os.RemoveAll(staging) //nolint:errcheck // best-effort cleanup after the mkdir failure below
		return nil, fmt.Errorf("create %s: %w", filepath.Join(staging, ".qunerve"), err)
	}

	return &Tx{root: root, staging: staging, newRoot: true}, nil
}

// RootStagingDir returns the hidden sibling directory a new-root
// transaction stages root's content in. It already contains an empty
// .qunerve/ directory; the caller writes root's other initial content —
// .gitignore and project/ or auth/ — directly beneath it. It is only valid
// for a Tx returned by BeginNewRoot.
func (tx *Tx) RootStagingDir() string { return tx.staging }

// PublishRoot reveals a new-root transaction's staged content as root with
// one rename, after synchronizing every staged file and directory so the
// publication survives a crash. It reports ErrRootAlreadyExists when a
// concurrent transaction published root first, which the rename detects
// because a published root is never an empty directory. It is only valid
// for a Tx returned by BeginNewRoot and must be called at most once.
func (tx *Tx) PublishRoot() error {
	if !tx.newRoot {
		return errors.New("PublishRoot called on a transaction that was not started with BeginNewRoot")
	}
	if err := syncTree(tx.staging); err != nil {
		return err
	}
	if err := os.Rename(tx.staging, tx.root); err != nil {
		if isDirectoryNotEmpty(err) {
			return fmt.Errorf("%w: %s", ErrRootAlreadyExists, tx.root)
		}
		return fmt.Errorf("publish %s: %w", tx.root, err)
	}
	tx.published = true
	return syncDir(filepath.Dir(tx.root))
}

// isDirectoryNotEmpty reports whether err is the failure a rename returns
// when its target is an existing, non-empty directory. POSIX permits either
// errno for that case, so both are treated as the same outcome.
func isDirectoryNotEmpty(err error) bool {
	return errors.Is(err, syscall.ENOTEMPTY) || errors.Is(err, syscall.EEXIST)
}
