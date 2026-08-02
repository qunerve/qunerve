package localroot

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/qunerve/qunerve/internal/auth/layout"
	"github.com/qunerve/qunerve/internal/auth/workspace"
	"github.com/qunerve/qunerve/internal/infra/fstx"
	"github.com/qunerve/qunerve/internal/project"
)

// NewAuthOptions configures NewAuth.
type NewAuthOptions struct {
	// Name is the optional Qunerve child directory name; empty defaults to
	// "qunerve".
	Name string
	// ParentDir is the existing application directory NewAuth is run from.
	ParentDir string
}

// NewAuth implements `qunerve auth new [name]`. It ensures the named
// Qunerve child of ParentDir has a valid local auth/, deriving the auth
// domain name "<project-name>-auth" from ParentDir's own base name — not
// from an existing project/, so the domain name is identical whether
// NewAuth runs before or after New.
//
// When the child is absent, NewAuth stages the complete child — .gitignore,
// .qunerve/, and auth/ — and publishes it with one rename. When a valid
// child already exists, it composes with an absent auth/ (generating a
// default-policy domain), a config-only auth/authority.yaml declaration with
// no issued artifacts (generating from that declaration), a valid
// project-only child (generating auth/ and then reconfiguring project/ to
// auth: required), or the narrowly defined interrupted composition state:
// issued local auth beside a project that is still auth: none or is missing
// only its auth.yaml binding. It refuses every other existing auth/ state
// without modifying it or an existing project.
//
// The project-only case is two separate publications, not one: auth/ is
// generated and published first, and only once that succeeds does NewAuth
// reconfigure project/ to use it. There is no lock across the two, so a
// failure between them — including the project's own validation refusing
// the new configuration — leaves auth/ generated and valid, and project/
// exactly as it was (project.ConfigureAuth writes nothing until its own
// validation passes). Rerunning NewAuth recognizes that narrow state and
// retries only the project reconfiguration. It does not reconfigure a
// project that already resolves with auth, because that could replace an
// intentional existing binding.
func NewAuth(opts NewAuthOptions) error {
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
	domainName := projectName + "-auth"
	root := filepath.Join(opts.ParentDir, childName)

	info, err := os.Stat(root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return newAuthRootLevel(root, domainName)
		}
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s already exists and is not a directory", root)
	}
	return ensureAuthInExistingRoot(root, domainName, "qunerve auth new")
}

// newAuthRootLevel builds an entirely new Qunerve root containing only
// auth/, staged beside root and published with one rename. If a concurrent
// transaction publishes root first, newAuthRootLevel falls back to
// composing with the now-existing root instead of failing.
func newAuthRootLevel(root, domainName string) error {
	tx, err := fstx.BeginNewRoot(root)
	if err != nil {
		if errors.Is(err, fstx.ErrRootAlreadyExists) {
			return ensureAuthInExistingRoot(root, domainName, "qunerve auth new")
		}
		return err
	}
	defer tx.Close()

	staging := tx.RootStagingDir()
	if err := writeNewRootGitIgnore(staging); err != nil {
		return err
	}
	if err := workspace.Create(workspace.CreateOptions{
		Name:   domainName,
		Root:   filepath.Join(staging, "auth"),
		Policy: workspace.DefaultPolicy(),
	}); err != nil {
		return err
	}
	return tx.PublishRoot()
}

// ensureAuthInExistingRoot adds or generates auth/ inside an already-existing,
// recognized Qunerve root, then reconfigures an existing project-only child to
// auth: required. Both auth new and auth init use this one workflow so they
// enforce identical layout and binding rules. It runs under root's
// transaction lock so it never interleaves with a concurrent setup command
// against the same root; the recognized-root check runs before that lock is
// acquired, so a directory this package must never touch is never mutated
// even by beginning a transaction against it.
func ensureAuthInExistingRoot(root, domainName, command string) error {
	ok, err := isRecognizedRoot(root)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s exists and contains entries %s does not recognize; refusing to modify it", root, command)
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
	if projState == projectInvalid {
		return fmt.Errorf("%s exists but is not a recognized project; %s refuses to modify it",
			filepath.Join(root, "project"), command)
	}

	authDir := filepath.Join(root, "auth")
	authSt, err := inspectAuth(root)
	if err != nil {
		return err
	}
	if authSt == authInvalid {
		return fmt.Errorf("%s already exists; %s refuses to modify an unrecognized auth/", authDir, command)
	}
	if projState == projectAbsent && authSt == authIssued {
		return fmt.Errorf("%s already exists; %s refuses to modify an existing auth/", authDir, command)
	}
	if projState == projectValid {
		if err := projectCanAcceptLocalAuth(filepath.Join(root, "project"), command); err != nil {
			return err
		}
	}

	if err := ensureRootGitIgnore(tx, root); err != nil {
		return err
	}

	switch authSt {
	case authAbsent:
		if err := workspace.Create(workspace.CreateOptions{
			Name:   domainName,
			Root:   authDir,
			Policy: workspace.DefaultPolicy(),
		}); err != nil {
			return err
		}
	case authConfigOnly:
		if err := workspace.CreateFromDeclaration(authDir); err != nil {
			return err
		}
	case authIssued:
		// The project state below determines whether this is a safe retry of a
		// previously interrupted local composition or an already completed
		// setup that must be left alone.
	}

	switch projState {
	case projectAbsent:
		return nil
	case projectValid:
		return configureProjectForLocalAuth(filepath.Join(root, "project"), root, command)
	}
	return fmt.Errorf("inspect %s: unknown project state", root)
}

// configureProjectForLocalAuth binds a project to its sibling local auth
// domain after that domain has been generated. A generated auth directory is
// normally immutable to auth new, except when a prior invocation stopped
// after publishing auth/ but before publishing the project's binding.
func projectCanAcceptLocalAuth(projectDir, command string) error {
	resolved, err := project.Load(projectDir, project.BrokerScope(), time.Now())
	switch {
	case err == nil && resolved.Insecure:
		return nil
	case errors.Is(err, project.ErrAuthBindingMissing):
		return nil
	case err == nil:
		return fmt.Errorf("%s already resolves with auth; %s refuses to replace its existing binding", projectDir, command)
	default:
		return fmt.Errorf("inspect %s before %s configures local auth: %w", projectDir, command, err)
	}
}

func configureProjectForLocalAuth(projectDir, root, command string) error {
	if err := projectCanAcceptLocalAuth(projectDir, command); err != nil {
		return err
	}
	return project.ConfigureAuth(project.ConfigureAuthOptions{
		ProjectDir:    projectDir,
		AuthArg:       "auth",
		InvocationDir: root,
	})
}

// ConfigureAuthOptions configures ConfigureAuth.
type ConfigureAuthOptions struct {
	// ProjectDir is the immediate current project.
	ProjectDir string
	// AuthArg is the raw auth argument: an auth-domain root or a delivered
	// bundle root.
	AuthArg string
	// InvocationDir is the directory AuthArg is resolved against — the
	// caller's working directory, which is ProjectDir for every real
	// invocation.
	InvocationDir string
}

// ConfigureAuth implements `qunerve auth config <path>`: it points
// ProjectDir at externally delivered auth, creating no local auth/. It
// never opens authority/ — only project.ResolveAuthArg's marker check
// (authority.yaml vs. bundle.yaml) and the delivered bundle/ subtree
// are read.
func ConfigureAuth(opts ConfigureAuthOptions) error {
	return project.ConfigureAuth(project.ConfigureAuthOptions{
		ProjectDir:    opts.ProjectDir,
		AuthArg:       opts.AuthArg,
		InvocationDir: opts.InvocationDir,
	})
}

// InitializeAuthOptions configures InitializeAuth.
type InitializeAuthOptions struct {
	// RootDir is the immediate current Qunerve directory being initialized.
	RootDir string
}

// InitializeAuth implements `qunerve auth init`. It creates or completes the
// local auth/ subtree of an existing Qunerve root without creating project/.
// The auth domain name is derived from the root's parent application directory,
// so /work/amazon/qunerve becomes amazon-auth.
func InitializeAuth(opts InitializeAuthOptions) error {
	root := opts.RootDir
	info, err := os.Stat(root)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s must be an existing Qunerve directory", root)
	}

	projectName := filepath.Base(filepath.Dir(root))
	if !layout.ValidName(projectName) {
		return fmt.Errorf("project name %q, derived from the parent of %s, must be non-empty and use only letters, digits, '-', or '_'",
			projectName, root)
	}
	return ensureAuthInExistingRoot(root, projectName+"-auth", "qunerve auth init")
}
