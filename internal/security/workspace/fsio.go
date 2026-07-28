package workspace

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/qunerve/qunerve/internal/security/layout"
)

// writeFile creates a file with exactly mode, fsyncs it, and fails if it
// already exists.
//
// os.WriteFile would apply the umask and silently truncate an existing file.
// Neither is acceptable here: a domain's permissions are part of its
// contract, and overwriting a key that another artifact was already signed
// against is never the intent.
func writeFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	// Chmod because O_CREATE's mode is masked by the process umask, and a
	// domain that happens to be created under a permissive umask must not
	// end up group- or world-readable.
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

// mkdirAll creates each directory with owner-only permissions, correcting for
// the umask the same way writeFile does.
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
//
// Writing and fsyncing a file guarantees its contents survive a crash; it
// does not guarantee the directory entry naming it does. Without this a
// domain can come back missing files that were successfully written.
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
// beside path and renames it into place, so path is never observably absent
// and is replaced atomically by a same-filesystem rename.
//
// The temporary name is never predictable. A fixed name like
// "<path>.tmp" would have to be cleared before use, and clearing it safely
// means knowing in advance that it is a plain file — something another
// process, or an attacker, could have arranged not to be true. os.CreateTemp
// sidesteps the question by handing back a name nothing else could have
// created, so the only thing ever removed here is a file this call itself
// just made.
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
			// Only ever removes the exact regular file this call created —
			// never RemoveAll, and never a path anything else chose.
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
