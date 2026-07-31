package fstx

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Stage creates a fresh, owner-only staging directory beneath the
// transaction's setup/staging/ tree, named after label, for content the
// caller builds and validates before calling Publish. The returned
// directory is private to this Tx; the caller must not stage more than one
// directory per label at a time. Stage is only valid for a Tx returned by
// Begin; a Tx returned by BeginNewRoot stages content directly beneath
// RootStagingDir instead.
func (tx *Tx) Stage(label string) (string, error) {
	if tx.newRoot {
		return "", fmt.Errorf("Stage called on a new-root transaction; use RootStagingDir instead")
	}
	dir, err := os.MkdirTemp(tx.staging, label+"-*")
	if err != nil {
		return "", fmt.Errorf("create staging directory for %s: %w", label, err)
	}
	if err := os.Chmod(dir, dirMode); err != nil {
		os.RemoveAll(dir) //nolint:errcheck // best-effort cleanup after the chmod failure below
		return "", fmt.Errorf("restrict staging directory %s: %w", dir, err)
	}
	return dir, nil
}

// Publish atomically moves staging — a directory previously returned by
// Stage — to target, which must be a path beneath the transaction's root.
// Publish refuses to replace an existing object at target and refuses a
// target reached through a symlink at any path component between root and
// target's parent. It synchronizes staging before the rename and target's
// parent directory after, so a successful Publish survives a crash.
func (tx *Tx) Publish(staging, target string) error {
	if err := tx.checkOwnedTarget(target); err != nil {
		return err
	}
	if _, err := os.Lstat(target); err == nil {
		return fmt.Errorf("%s already exists; refusing to replace it", target)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect %s: %w", target, err)
	}
	if err := syncTree(staging); err != nil {
		return err
	}
	if err := os.Rename(staging, target); err != nil {
		return fmt.Errorf("publish %s to %s: %w", staging, target, err)
	}
	return syncDir(filepath.Dir(target))
}

// ReplaceFile atomically creates or overwrites target with data and mode,
// using a temporary sibling file and a rename so a reader never observes a
// partial write. It refuses a target reached through a symlink at any path
// component, and refuses an existing target that is not itself a regular
// file.
func (tx *Tx) ReplaceFile(target string, data []byte, mode fs.FileMode) error {
	if err := tx.checkOwnedTarget(target); err != nil {
		return err
	}
	if info, err := os.Lstat(target); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s exists and is not a regular file; refusing to replace it", target)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect %s: %w", target, err)
	}

	dir := filepath.Dir(target)
	f, err := os.CreateTemp(dir, filepath.Base(target)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}
	tmp := f.Name()
	renamed := false
	defer func() {
		if !renamed {
			os.Remove(tmp) //nolint:errcheck // best-effort cleanup on the error path below
		}
	}()
	if err := f.Chmod(mode); err != nil {
		f.Close() //nolint:errcheck // returning the chmod error; nothing left to flush
		return fmt.Errorf("set permissions on %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close() //nolint:errcheck // returning the write error; nothing left to flush
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		f.Close() //nolint:errcheck // returning the sync error; nothing left to flush
		return fmt.Errorf("sync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, target); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmp, target, err)
	}
	renamed = true
	return syncDir(dir)
}

// WriteNewFile creates path with data and mode, failing if it already
// exists, and fsyncs it before returning. It is a building block for
// populating a directory a caller will publish as a unit — such as the
// staging directory RootStagingDir returns — rather than a Tx-scoped
// operation against an already-published root.
func WriteNewFile(path string, data []byte, mode fs.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if err := f.Chmod(mode); err != nil {
		f.Close() //nolint:errcheck // returning the chmod error; nothing left to flush
		return fmt.Errorf("set permissions on %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close() //nolint:errcheck // returning the write error; nothing left to flush
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		f.Close() //nolint:errcheck // returning the sync error; nothing left to flush
		return fmt.Errorf("sync %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}

// checkOwnedTarget verifies target lies beneath tx.root and that no path
// component between root and target's parent is a symlink or a
// non-directory object. It also rejects calls against a new-root
// transaction, whose root does not exist yet: Publish and ReplaceFile are
// only valid for a Tx returned by Begin.
func (tx *Tx) checkOwnedTarget(target string) error {
	if tx.newRoot {
		return fmt.Errorf("publish target %s: not valid on a new-root transaction; write beneath RootStagingDir instead", target)
	}
	rel, err := filepath.Rel(tx.root, target)
	if err != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || rel == ".." {
		return fmt.Errorf("publish target %s is outside transaction root %s", target, tx.root)
	}

	parent := filepath.Dir(target)
	parentRel, err := filepath.Rel(tx.root, parent)
	if err != nil {
		return fmt.Errorf("resolve %s relative to %s: %w", parent, tx.root, err)
	}
	if parentRel == "." {
		return nil
	}

	cur := tx.root
	for _, part := range strings.Split(parentRel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s does not exist; publish requires an existing parent directory", cur)
			}
			return fmt.Errorf("inspect %s: %w", cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink; refusing to publish through it", cur)
		}
		if !info.IsDir() {
			return fmt.Errorf("%s exists and is not a directory", cur)
		}
	}
	return nil
}

// syncDir fsyncs dir itself, forcing its directory entry changes (a rename
// or a new file) to be durable.
func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	defer f.Close()
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", dir, err)
	}
	return nil
}

// syncTree fsyncs every regular file beneath root and then every directory
// beneath and including root, so content Publish is about to rename into
// place is durable even if the caller wrote it without syncing along the
// way.
func syncTree(root string) error {
	var dirs []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirs = append(dirs, path)
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("open %s: %w", path, err)
		}
		defer f.Close()
		if err := f.Sync(); err != nil {
			return fmt.Errorf("sync %s: %w", path, err)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("walk %s: %w", root, err)
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := syncDir(dirs[i]); err != nil {
			return err
		}
	}
	return nil
}
