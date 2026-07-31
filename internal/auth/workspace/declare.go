package workspace

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/qunerve/qunerve/internal/auth/identity"
	"github.com/qunerve/qunerve/internal/auth/layout"
)

// CreateFromDeclaration is the authority.yaml-only counterpart to Create: it
// generates authority/ and bundle/ from an authority.yaml an administrator
// has already written, rather than deriving the declaration from flags.
//
// dir must already exist and contain exactly one regular file,
// authority.yaml, with a valid declaration and no issued artifacts — the
// state CheckConfigOnly recognizes. Unlike Create, dir itself is never
// renamed into place: authority.yaml already lives at its real path. The
// complete authority and bundle trees are therefore built and validated
// together in a temporary sibling first, before either tree is published to
// dir.
//
// Publishing the two top-level trees still requires two renames. A process
// interruption between them can leave authority/ without bundle/; that
// state is deliberately refused rather than resumed because this package does
// not own a transaction spanning both published subtrees. Ordinary
// construction or validation failures occur before either permanent subtree is
// published.
func CreateFromDeclaration(dir string) error {
	if err := CheckConfigOnly(dir); err != nil {
		return err
	}
	dom := layout.NewDomain(dir)

	var sec authorityDocument
	if err := decodeStrict(dom.AuthorityYAML(), &sec); err != nil {
		return fmt.Errorf("%s: %w", dom.AuthorityYAML(), err)
	}
	if err := sec.validate(); err != nil {
		return fmt.Errorf("%s: %w", dom.AuthorityYAML(), err)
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
// authority.yaml, and nothing else — the one state CreateFromDeclaration
// accepts as a starting point. A partially generated domain (authority.yaml
// plus an interrupted authority/ or bundle/) does not match this and
// must be refused rather than resumed, since nothing here can prove that
// nothing else touched it meanwhile.
func CheckConfigOnly(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", dir, err)
	}
	if len(entries) != 1 || entries[0].Name() != "authority.yaml" || !entries[0].Type().IsRegular() {
		return fmt.Errorf("%s must contain exactly one regular file, authority.yaml, with no issued artifacts", dir)
	}
	return nil
}

// stageAndPublishDeclaredDomain builds and verifies both generated subtrees
// before it publishes either. authority.yaml is copied only into staging for
// validation; the administrator's original declaration remains untouched.
func stageAndPublishDeclaredDomain(dir string, authority *identity.Authority, name string, policy Policy, sans []string) error {
	parent := filepath.Dir(dir)
	staging, err := os.MkdirTemp(parent, "."+filepath.Base(dir)+".staging-")
	if err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	// The staging directory only holds artifacts until their two subtrees have
	// been moved into the declared domain. It must never survive a successful
	// issuance: its remaining authority.yaml would make the parent Qunerve root
	// look foreign to a later setup command.
	defer os.RemoveAll(staging)
	if err := os.Chmod(staging, layout.DirMode); err != nil {
		return fmt.Errorf("restrict staging directory: %w", err)
	}

	config, err := os.ReadFile(layout.NewDomain(dir).AuthorityYAML())
	if err != nil {
		return fmt.Errorf("read declaration: %w", err)
	}
	staged := layout.NewDomain(staging)
	if err := writeAuthority(staged.Authority(), authority); err != nil {
		return err
	}
	if err := writeBundle(staged.Bundle(), authority, name, policy, sans); err != nil {
		return err
	}
	if err := writeFile(staged.AuthorityYAML(), config, layout.PublicFileMode); err != nil {
		return err
	}
	if err := validateStaged(staging, name, policy); err != nil {
		return fmt.Errorf("validate generated domain: %w", err)
	}
	if err := syncDir(staging); err != nil {
		return err
	}

	for _, subtree := range []string{"authority", "bundle"} {
		target := filepath.Join(dir, subtree)
		if _, err := os.Lstat(target); err == nil {
			return fmt.Errorf("%s already exists", target)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("inspect %s: %w", target, err)
		}
	}
	for _, subtree := range []string{"authority", "bundle"} {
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
