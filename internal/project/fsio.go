package project

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/qunerve/qunerve/internal/auth/layout"
)

// writeFile, mkdirAll, and syncDir duplicate internal/auth/workspace's
// own helpers of the same name. They hold no security logic — just
// filesystem hygiene — so duplicating them costs nothing and keeps this
// package from having any reason to import workspace.
// writeTempThenLinkNoReplace has no workspace counterpart: workspace never
// needs a no-replace publish, since every file it writes is either brand
// new (writeFile's O_EXCL already refuses to clobber) or explicitly
// replacing known-stale material under a lock this package doesn't hold.

// writeFile creates a file with exactly mode, fsyncs it, and fails if it
// already exists.
func writeFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	// Chmod because O_CREATE's mode is masked by the process umask.
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return fmt.Errorf("set permissions on %s: %w", path, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}

// mkdirAll creates each directory with owner-only permissions, correcting
// for the umask the same way writeFile does.
func mkdirAll(dirs ...string) error {
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, layout.DirMode); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
		if err := os.Chmod(dir, layout.DirMode); err != nil {
			return fmt.Errorf("set permissions on %s: %w", dir, err)
		}
	}
	return nil
}

// syncDir flushes a directory's own entries, not just the files inside it.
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

// writeTempThenRename writes data to a freshly created, uniquely named file
// beside path and renames it into place, replacing whatever was there.
// Unlike writeTempThenLinkNoReplace, this is for a file ConfigureAuth is
// explicitly allowed to overwrite (an existing auth.yaml, re-pointed at
// different delivered auth) or replace with new content (qunerve.yaml's
// auth field and broker scheme).
func writeTempThenRename(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}
	tmp := f.Name()
	renamed := false
	defer func() {
		if !renamed {
			os.Remove(tmp)
		}
	}()

	if err := f.Chmod(mode); err != nil {
		f.Close()
		return fmt.Errorf("set permissions on %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmp, path, err)
	}
	renamed = true
	return nil
}

// writeTempThenLinkNoReplace writes data to a freshly created, uniquely
// named file beside path and links it — never renames it — into place.
//
// A rename would silently replace whatever already sat at path, which is
// wrong for a file like auth.yaml that a concurrent invocation might
// have just created: the two would race, and one binding would vanish
// without either caller knowing. os.Link instead fails with a wrapped
// os.ErrExist if path already exists, so the loser of that race gets a
// clear error rather than clobbering the winner. Because the temp file is
// fully written and fsynced before the link is made, no reader ever
// observes a partially written path either.
func writeTempThenLinkNoReplace(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}
	tmp := f.Name()
	defer os.Remove(tmp)

	if err := f.Chmod(mode); err != nil {
		f.Close()
		return fmt.Errorf("set permissions on %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	if err := os.Link(tmp, path); err != nil {
		return fmt.Errorf("publish %s: %w", path, err)
	}
	return nil
}
