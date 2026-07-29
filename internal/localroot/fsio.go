package localroot

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/qunerve/qunerve/internal/auth/layout"
)

// defaultChildName is the Qunerve child directory name New and NewAuth use
// when no explicit name is given.
const defaultChildName = "qunerve"

// rootGitIgnoreLines are the two entries a Qunerve root's own .gitignore
// must contain: the local authority and the root-local setup state, both
// machine-specific and never portable.
var rootGitIgnoreLines = []string{"/auth/", "/.qunerve/"}

var rootGitIgnoreBody = strings.Join(rootGitIgnoreLines, "\n") + "\n"

func writeFile(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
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

func newStagingDir(target string) (staging string, err error) {
	parent := filepath.Dir(target)
	staging, err = os.MkdirTemp(parent, "."+filepath.Base(target)+".staging-")
	if err != nil {
		return "", fmt.Errorf("create staging directory: %w", err)
	}
	if err := os.Chmod(staging, layout.DirMode); err != nil {
		os.RemoveAll(staging)
		return "", fmt.Errorf("restrict staging directory: %w", err)
	}
	return staging, nil
}

func ensureRootQunerveDir(root string) error {
	dir := filepath.Join(root, ".qunerve")
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if err := os.Mkdir(dir, layout.DirMode); err != nil {
				return fmt.Errorf("create %s: %w", dir, err)
			}
			return nil
		}
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s exists and is not a directory", dir)
	}
	return nil
}

func ensureRootGitIgnore(root string) error {
	path := filepath.Join(root, ".gitignore")
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return writeFile(path, []byte(rootGitIgnoreBody), layout.PublicFileMode)
		}
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s exists and is not a regular file", path)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	var missing []string
	for _, line := range rootGitIgnoreLines {
		if !bytes.Contains(data, []byte(line)) {
			missing = append(missing, line)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	content := string(data)
	if content != "" && !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	for _, line := range missing {
		content += line + "\n"
	}
	return writeTempThenRename(path, []byte(content), layout.PublicFileMode)
}

// buildStagedRoot handles the shared orchestration of setting up a new Qunerve
// root, generating a .gitignore, an internal `.qunerve` dir, and running the
// specific buildFn, before renaming the entire staging directory into place.
func buildStagedRoot(root string, buildFn func(stagingDir string) error) error {
	staging, err := newStagingDir(root)
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			os.RemoveAll(staging)
		}
	}()

	if err := writeFile(filepath.Join(staging, ".gitignore"), []byte(rootGitIgnoreBody), layout.PublicFileMode); err != nil {
		return err
	}
	if err := os.Mkdir(filepath.Join(staging, ".qunerve"), layout.DirMode); err != nil {
		return fmt.Errorf("create .qunerve: %w", err)
	}
	if err := buildFn(staging); err != nil {
		return err
	}

	if err := syncDir(staging); err != nil {
		return err
	}
	if err := os.Rename(staging, root); err != nil {
		return fmt.Errorf("publish %s: %w", root, err)
	}
	published = true
	return syncDir(filepath.Dir(root))
}
