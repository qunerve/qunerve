package workspace

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/qunerve/qunerve/internal/auth/identity"
	"github.com/qunerve/qunerve/internal/auth/layout"
)

// CreateFromDeclaration is the config-only counterpart to Create: it
// generates authority/ and deployment/ from a config.yaml an administrator
// has already written, rather than deriving the declaration from flags.
//
// dir must already exist and contain exactly one regular file, config.yaml,
// with a valid declaration and no issued artifacts — the state
// CheckConfigOnly recognizes. Unlike Create, dir itself is never renamed
// into place: config.yaml already lives at its real path. The complete
// authority and deployment trees are therefore built and validated together
// in a temporary sibling first, before either tree is published to dir.
//
// Publishing the two top-level trees still requires two renames. A process
// interruption between them can leave authority/ without deployment/; that
// state is deliberately refused rather than resumed because this package has
// no root transaction or lock. Recovering that interruption is owned by the
// future local-setup transaction work. Ordinary construction or validation
// failures occur before either permanent subtree is published.
func CreateFromDeclaration(dir string) error {
	if err := CheckConfigOnly(dir); err != nil {
		return err
	}
	dom := layout.NewDomain(dir)

	var sec securityDocument
	if err := decodeStrict(dom.ConfigYAML(), &sec); err != nil {
		return fmt.Errorf("%s: %w", dom.ConfigYAML(), err)
	}
	if err := sec.validate(); err != nil {
		return fmt.Errorf("%s: %w", dom.ConfigYAML(), err)
	}
	policy := sec.TLS.decode()
	sans := sec.Broker.CertificateSANs

	authority, err := identity.NewAuthority()
	if err != nil {
		return err
	}

	return stageAndPublishDeclaredDomain(dir, authority, sec.Name, policy, sans)
}

// CheckConfigOnly reports whether dir contains exactly one regular file,
// config.yaml, and nothing else — the one state CreateFromDeclaration
// accepts as a starting point. A partially generated domain (config.yaml
// plus an interrupted authority/ or deployment/) does not match this and
// must be refused rather than resumed, since nothing here can prove that
// nothing else touched it meanwhile.
func CheckConfigOnly(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", dir, err)
	}
	if len(entries) != 1 || entries[0].Name() != "config.yaml" || !entries[0].Type().IsRegular() {
		return fmt.Errorf("%s must contain exactly one regular file, config.yaml, with no issued artifacts", dir)
	}
	return nil
}

// stageAndPublishDeclaredDomain builds and verifies both generated subtrees
// before it publishes either. config.yaml is copied only into staging for
// validation; the administrator's original declaration remains untouched.
func stageAndPublishDeclaredDomain(dir string, authority *identity.Authority, name string, policy Policy, sans []string) error {
	parent := filepath.Dir(dir)
	staging, err := os.MkdirTemp(parent, "."+filepath.Base(dir)+".staging-")
	if err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	// The staging directory only holds artifacts until their two subtrees have
	// been moved into the declared domain. It must never survive a successful
	// issuance: its remaining config.yaml would make the parent Qunerve root
	// look foreign to a later setup command.
	defer os.RemoveAll(staging)
	if err := os.Chmod(staging, layout.DirMode); err != nil {
		return fmt.Errorf("restrict staging directory: %w", err)
	}

	config, err := os.ReadFile(layout.NewDomain(dir).ConfigYAML())
	if err != nil {
		return fmt.Errorf("read declaration: %w", err)
	}
	staged := layout.NewDomain(staging)
	if err := writeAuthority(staged.Authority(), authority); err != nil {
		return err
	}
	if err := writeDeployment(staged.Deployment(), authority, name, policy, sans); err != nil {
		return err
	}
	if err := writeFile(staged.ConfigYAML(), config, layout.PublicFileMode); err != nil {
		return err
	}
	if err := validateStaged(staging, name, policy); err != nil {
		return fmt.Errorf("validate generated domain: %w", err)
	}
	if err := syncDir(staging); err != nil {
		return err
	}

	for _, subtree := range []string{"authority", "deployment"} {
		target := filepath.Join(dir, subtree)
		if _, err := os.Lstat(target); err == nil {
			return fmt.Errorf("%s already exists", target)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect %s: %w", target, err)
		}
	}
	for _, subtree := range []string{"authority", "deployment"} {
		target := filepath.Join(dir, subtree)
		if err := os.Rename(filepath.Join(staging, subtree), target); err != nil {
			return fmt.Errorf("publish %s: %w", target, err)
		}
		if err := syncDir(dir); err != nil {
			return err
		}
	}
	return nil
}
