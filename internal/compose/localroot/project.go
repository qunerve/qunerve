package localroot

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/qunerve/qunerve/internal/auth/layout"
	"github.com/qunerve/qunerve/internal/infra/fstx"
	"github.com/qunerve/qunerve/internal/project"
)

// NewProjectOptions configures NewProject.
type NewProjectOptions struct {
	// Name is the optional Qunerve child directory name; empty defaults to
	// "qunerve".
	Name string
	// ParentDir is the existing application directory New is run from. Its
	// base name becomes the project name.
	ParentDir string
}

// NewProject implements `qunerve new [name]`. It ensures the named Qunerve child
// of ParentDir has a valid project/, deriving the project name from
// ParentDir's own base name.
//
// When the child is absent, New stages the complete child — .gitignore,
// .qunerve/, and project/ — in a temporary sibling directory and publishes
// it with one rename. When a valid child already exists with generated
// (issued) auth/ and no project/, New adds project/ alone, configured for
// that auth, without touching auth/. It refuses every other existing
// target state and never modifies ParentDir's other contents.
func NewProject(opts NewProjectOptions) error {
	childName := opts.Name
	if childName == "" {
		childName = defaultChildName
	}
	if !layout.ValidName(childName) {
		return fmt.Errorf("qunerve directory name %q must be non-empty and use only letters, digits, '-', or '_'", childName)
	}
	projectName := filepath.Base(opts.ParentDir)
	if !layout.ValidName(projectName) {
		return fmt.Errorf("project name %q, derived from %s, must be non-empty and use only letters, digits, '-', or '_'",
			projectName, opts.ParentDir)
	}
	root := filepath.Join(opts.ParentDir, childName)

	info, err := os.Stat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return newRootLevel(root, projectName)
		}
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s already exists and is not a directory", root)
	}
	return newIntoExistingRoot(root, projectName)
}

// newRootLevel builds an entirely new Qunerve root: .gitignore, .qunerve/,
// and an auth: none project/, staged beside root and published with one
// rename. If a concurrent transaction publishes root first, newRootLevel
// falls back to composing with the now-existing root instead of failing.
func newRootLevel(root, projectName string) error {
	tx, err := fstx.BeginNewRoot(root)
	if err != nil {
		if errors.Is(err, fstx.ErrRootAlreadyExists) {
			return newIntoExistingRoot(root, projectName)
		}
		return err
	}
	defer tx.Close()

	staging := tx.RootStagingDir()
	if err := writeNewRootGitIgnore(staging); err != nil {
		return err
	}
	if err := project.New(project.NewOptions{
		Name:          projectName,
		Target:        filepath.Join(staging, "project"),
		InvocationDir: staging,
	}); err != nil {
		return err
	}
	return tx.PublishRoot()
}

// newIntoExistingRoot adds project/ to an already-existing, recognized
// Qunerve root. The only state New composes with here is a generated
// (issued) auth/ and no project/ — every other existing state, including a
// config-only auth/ declaration with no issued artifacts yet, is refused
// without modification. It runs under root's transaction lock so it never
// interleaves with a concurrent setup command against the same root; the
// recognized-root check runs before that lock is acquired, so a directory
// this package must never touch — such as an application root containing
// services/ — is never mutated even by beginning a transaction against it.
func newIntoExistingRoot(root, projectName string) error {
	ok, err := isRecognizedRoot(root)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s exists and contains entries qunerve new does not recognize; refusing to modify it", root)
	}

	tx, err := fstx.Begin(root)
	if err != nil {
		return err
	}
	defer tx.Close()

	projState, err := inspectProject(root)
	if err != nil {
		return err
	}
	if projState != projectAbsent {
		return fmt.Errorf("%s already exists; qunerve new refuses to modify an existing project", filepath.Join(root, "project"))
	}
	authSt, err := inspectAuth(root)
	if err != nil {
		return err
	}
	if authSt != authIssued {
		return fmt.Errorf("%s does not contain a generated auth/ directory; qunerve new refuses to modify %s",
			filepath.Join(root, "auth"), root)
	}

	target := filepath.Join(root, "project")
	return project.New(project.NewOptions{
		Name:          projectName,
		Target:        target,
		AuthArg:       "auth",
		InvocationDir: root,
	})
}

// InitializeProjectOptions configures InitializeProject.
type InitializeProjectOptions struct {
	// RootDir is the immediate current directory being initialized.
	RootDir string
}

// InitializeProject implements `qunerve init`. It derives the project name from
// the base name of RootDir's parent application directory, accepts only an
// empty RootDir or one already recognized by this package (a regular
// .gitignore, a valid auth/, and/or root-local .qunerve/ setup state), and
// refuses every other existing entry, including application source,
// service directories, and an already-existing project/ of any kind.
//
// Every check that can run without writing anything, including .qunerve/'s
// own type, runs before project/ is published. A wrong-typed .qunerve
// (a symlink or a plain file) is therefore refused up front rather than
// discovered after project/ already exists. Once project/ is published,
// updating a root .gitignore that already existed is the one remaining step
// that can still fail; if it does, the newly published project/ is removed,
// so a failure never leaves a project/ whose .gitignore does not yet account
// for it.
func InitializeProject(opts InitializeProjectOptions) error {
	root := opts.RootDir
	projectName := filepath.Base(filepath.Dir(root))
	if !layout.ValidName(projectName) {
		return fmt.Errorf("project name %q, derived from the parent of %s, must be non-empty and use only letters, digits, '-', or '_'",
			projectName, root)
	}

	ok, err := isRecognizedRoot(root)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s contains entries qunerve init does not recognize; refusing to modify it", root)
	}

	tx, err := fstx.Begin(root)
	if err != nil {
		return err
	}
	defer tx.Close()

	projState, err := inspectProject(root)
	if err != nil {
		return err
	}
	if projState != projectAbsent {
		return fmt.Errorf("%s already exists; qunerve init refuses to modify an existing project", filepath.Join(root, "project"))
	}
	authSt, err := inspectAuth(root)
	if err != nil {
		return err
	}
	switch authSt {
	case authAbsent, authIssued:
	default:
		return fmt.Errorf("%s is not a generated auth/ directory or is absent; qunerve init refuses to modify %s",
			filepath.Join(root, "auth"), root)
	}

	target := filepath.Join(root, "project")
	newOpts := project.NewOptions{Name: projectName, Target: target, InvocationDir: root}
	if authSt == authIssued {
		newOpts.AuthArg = "auth"
	}
	if err := project.New(newOpts); err != nil {
		return err
	}

	if err := ensureRootGitIgnore(tx, root); err != nil {
		os.RemoveAll(target) //nolint:errcheck // best-effort rollback; the update error is already being returned
		return fmt.Errorf("update %s: %w (the newly published project was removed)", filepath.Join(root, ".gitignore"), err)
	}
	return nil
}
