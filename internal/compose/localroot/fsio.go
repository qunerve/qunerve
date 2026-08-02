package localroot

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/qunerve/qunerve/internal/auth/layout"
	"github.com/qunerve/qunerve/internal/infra/fstx"
)

// defaultChildName is the Qunerve child directory name New and NewAuth use
// when no explicit name is given.
const defaultChildName = "qunerve"

// rootGitIgnoreLines are the two entries a Qunerve root's own .gitignore
// must contain: the local authority and the root-local setup state, both
// machine-specific and never portable.
var rootGitIgnoreLines = []string{"/auth/", "/.qunerve/"}

var rootGitIgnoreBody = strings.Join(rootGitIgnoreLines, "\n") + "\n"

// writeNewRootGitIgnore creates the default root .gitignore beneath a
// new-root transaction's staging directory. It is only used while building
// an entirely new root, where no .gitignore can already exist to preserve.
func writeNewRootGitIgnore(rootStagingDir string) error {
	return fstx.WriteNewFile(filepath.Join(rootStagingDir, ".gitignore"), []byte(rootGitIgnoreBody), layout.PublicFileMode)
}

// ensureRootGitIgnore adds the two entries a Qunerve root's .gitignore must
// contain to an already-published root — creating the file if absent, or
// preserving its existing content and appending exactly the entries it is
// missing. It publishes through tx so the write is covered by the same
// transaction lock and symlink checks as every other change tx makes to
// root.
func ensureRootGitIgnore(tx *fstx.Tx, root string) error {
	path := filepath.Join(root, ".gitignore")
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return tx.ReplaceFile(path, []byte(rootGitIgnoreBody), layout.PublicFileMode)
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
	return tx.ReplaceFile(path, []byte(content), layout.PublicFileMode)
}
