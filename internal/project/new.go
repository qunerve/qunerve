package project

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/qunerve/qunerve/internal/auth/layout"
)

// projectGitIgnoreBody keeps the machine-specific auth binding out of source
// control. Runtime state is rooted above a local project or is supplied by a
// deployment environment, so this portable configuration tree does not own a
// second ignored state directory.
const projectGitIgnoreBody = "# The auth binding names local or mounted material.\n" +
	"auth.yaml\n"

// brokerConfSeed is the initial user-owned NATS configuration.
// project creation
// writes this once, at creation, so a fresh project's broker is loopback-
// ready and JetStream-enabled without an edit — a bare placeholder
// satisfies neither, so a freshly created project could not pass development
// posture validation (JetStream enabled and storage contained under
// .qunerve/broker/) until an operator hand-wrote content
// nothing in the CLI's own output ever told them to write. After creation
// Qunerve never rewrites this file again; every subsequent edit, loopback
// or not, belongs to the operator.
const brokerConfSeedPrefix = "# Configure the generated development broker to loopback only.\n" +
	"host: 127.0.0.1\n" +
	"port: 4222\n" +
	"\n" +
	"# Keep this project's JetStream state in ignored local storage.\n" +
	"jetstream {\n"

// NewOptions configures New.
type NewOptions struct {
	// Name is the deployment's identity, written into qunerve.yaml.
	Name string
	// Target is the project directory to create. Must be absolute; must
	// not already exist as a non-empty directory.
	Target string
	// AuthArg is the raw auth argument. Empty means
	// auth: none.
	AuthArg string
	// InvocationDir is the directory AuthArg is resolved against — the
	// caller's working directory, not Target.
	InvocationDir string
	// BrokerURL overrides qunerve.yaml's broker.client_url. Empty keeps the
	// loopback default (tls://127.0.0.1:4222 or nats://127.0.0.1:4222,
	// matching the auth mode) — every deployment needs one before it
	// can reach a broker anywhere but the machine that created it, e.g. a
	// broker reached by container/service DNS name rather than loopback.
	// Load validates the published project exactly as a real deployment
	// would, so a URL scheme that disagrees with the auth mode is refused
	// there, not specially handled here.
	BrokerURL string
}

// New implements project creation. It stages a
// complete project — qunerve.yaml, .gitignore, sidecars/, broker/broker.conf,
// and, when AuthArg is given, auth.yaml — in a temporary sibling
// directory, validates it exactly as a real deployment would load it, and
// publishes it with one rename. A failure at any point leaves either
// nothing or a complete project, never a partial one.
//
// It never touches a domain beyond reading the deployment root
// AuthArg resolves to: no identity is created, and nothing is written
// back into it.
func New(opts NewOptions) error {
	if !layout.ValidName(opts.Name) {
		return fmt.Errorf("deployment name %q must be non-empty and use only letters, digits, '-', or '_'", opts.Name)
	}
	if err := checkEmptyTarget(opts.Target); err != nil {
		return err
	}

	mode := AuthNone
	clientURL := "nats://127.0.0.1:4222"
	var rootValue, domainName string
	if opts.AuthArg != "" {
		root, argWasAbsolute, err := ResolveAuthArg(opts.InvocationDir, opts.AuthArg)
		if err != nil {
			return err
		}
		rebased, err := RebaseRoot(opts.Target, root, argWasAbsolute)
		if err != nil {
			return err
		}
		var snapshot bundleYAMLDocument
		if err := decodeStrict(filepath.Join(root, "bundle.yaml"), &snapshot); err != nil {
			return err
		}
		mode = AuthRequired
		clientURL = "tls://127.0.0.1:4222"
		rootValue = rebased
		domainName = snapshot.Domain
	}
	if opts.BrokerURL != "" {
		clientURL = opts.BrokerURL
	}

	staging, err := os.MkdirTemp(filepath.Dir(opts.Target), "."+filepath.Base(opts.Target)+".staging-")
	if err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	published := false
	defer func() {
		if !published {
			os.RemoveAll(staging)
		}
	}()
	if err := os.Chmod(staging, layout.DirMode); err != nil {
		return fmt.Errorf("restrict staging directory: %w", err)
	}

	// Decide state placement from the final project location, not the hidden
	// sibling staging directory. A local root's project is staged beneath a
	// temporary root whose name is deliberately not "project".
	stateRoot, err := ResolveStateRoot(opts.Target)
	if err != nil {
		return err
	}
	storeDir, err := RelativeStatePath(opts.Target, stateRoot, "broker", "jetstream")
	if err != nil {
		return err
	}
	if err := writeProjectSkeleton(staging, opts.Name, mode, clientURL, storeDir); err != nil {
		return err
	}
	if mode == AuthRequired {
		body, err := marshalBinding(domainName, rootValue)
		if err != nil {
			return err
		}
		if err := writeFile(filepath.Join(staging, "auth.yaml"), body, layout.PublicFileMode); err != nil {
			return err
		}
	}

	// staging and opts.Target share a parent directory, so a root rebased
	// relative to opts.Target resolves identically when read from staging:
	// filepath.Join+Clean is purely lexical and does not depend on which of
	// two same-depth sibling directories it is joined against. This is what
	// lets New validate the tree it is about to publish, in place, before
	// publishing it.
	if _, err := Load(staging, BrokerScope(), time.Now()); err != nil {
		return fmt.Errorf("validate new project: %w", err)
	}

	if err := syncDir(staging); err != nil {
		return err
	}
	if err := publishTarget(staging, opts.Target); err != nil {
		return err
	}
	published = true
	return syncDir(filepath.Dir(opts.Target))
}

// publishTarget renames staging into place. os.Rename refuses to replace an
// existing directory, so an already-existing, empty target checkEmptyTarget
// allowed through is removed immediately first. os.Remove refuses anything that
// is not empty, so a target that gained content between the two checks is
// caught here rather than silently replaced.
func publishTarget(staging, target string) error {
	if _, err := os.Stat(target); err == nil {
		if err := os.Remove(target); err != nil {
			return fmt.Errorf("remove empty target directory %s: %w", target, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect %s: %w", target, err)
	}
	if err := os.Rename(staging, target); err != nil {
		return fmt.Errorf("publish project: %w", err)
	}
	return nil
}

// writeProjectSkeleton lays down the parts of a project every deployment
// has, auth or none.
func writeProjectSkeleton(dir, name string, mode AuthMode, clientURL, storeDir string) error {
	cfg := DeploymentConfig{Version: schemaVersion, Name: name, Auth: mode}
	cfg.Broker.ClientURL = clientURL
	body, err := marshalDocument("qunerve.yaml", &cfg)
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, "qunerve.yaml"), body, layout.PublicFileMode); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(dir, ".gitignore"), []byte(projectGitIgnoreBody), layout.PublicFileMode); err != nil {
		return err
	}
	if err := mkdirAll(filepath.Join(dir, "sidecars"), filepath.Join(dir, "broker")); err != nil {
		return err
	}
	brokerConf := brokerConfSeedPrefix + "  store_dir: \"" + filepath.ToSlash(storeDir) + "\"\n}\n"
	if err := writeFile(filepath.Join(dir, "broker", "broker.conf"), []byte(brokerConf), layout.PublicFileMode); err != nil {
		return err
	}
	return syncDir(dir)
}

// checkEmptyTarget refuses a non-empty target directory but, unlike
// auth new's own checkTarget, allows an already-existing empty one —
// deployment creation owns an empty target, while binding operates on an
// already-populated project.
func checkEmptyTarget(target string) error {
	if target == "" {
		return errors.New("project output path is required")
	}
	info, err := os.Lstat(target)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("inspect %s: %w", target, err)
	case info.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%s is a symlink; refusing to create a project through it", target)
	case !info.IsDir():
		return fmt.Errorf("%s already exists and is not a directory", target)
	}
	entries, err := os.ReadDir(target)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", target, err)
	}
	if len(entries) > 0 {
		return fmt.Errorf("%s already exists and is not empty; project creation never writes into an existing populated directory", target)
	}
	return nil
}
