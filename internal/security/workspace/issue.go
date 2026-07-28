package workspace

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/qunerve/qunerve/internal/natsidentity"
	"github.com/qunerve/qunerve/internal/natspki"
	"github.com/qunerve/qunerve/internal/security/badge"
	"github.com/qunerve/qunerve/internal/security/identity"
	"github.com/qunerve/qunerve/internal/security/layout"
)

// ErrBadgeExists reports that the named identity already has a badge.
// security badge new never overwrites; security badge reissue is the only
// command that replaces one.
var ErrBadgeExists = errors.New("badge already exists")

// ErrBadgeNotFound reports that security badge reissue was asked to replace
// a badge that was never created.
var ErrBadgeNotFound = errors.New("badge does not exist")

// IssueBadges creates one badge per name, independently.
//
// Each name is attempted regardless of whether an earlier one failed, and a
// badge that was successfully written is never removed because a later name
// in the same invocation failed. The returned slice lists every name that now
// has a badge; a non-nil error names the ones that do not, and issued is
// still meaningful when err is non-nil.
func IssueBadges(dom *Domain, kind layout.Kind, names []string) (issued []string, err error) {
	auth, loadErr := loadIssuingAuthority(dom)
	if loadErr != nil {
		return nil, loadErr
	}

	var errs []error
	for _, name := range names {
		if issueErr := issueOneBadge(dom, auth, kind, name, false); issueErr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, issueErr))
			continue
		}
		issued = append(issued, name)
	}
	return issued, errors.Join(errs...)
}

// ReissueBadge replaces one existing badge with a freshly minted identity of
// the same kind and name, under the domain's current — immutable — issuance
// policy.
//
// The new badge is written to a temporary file in the same directory,
// fsynced, and only then renamed over the old one. The old badge is
// therefore never observably absent: every reader sees either the previous
// badge or the new one, never neither, however the process is interrupted.
func ReissueBadge(dom *Domain, kind layout.Kind, name string) error {
	path, err := dom.paths.Deployment().Badge(kind, name)
	if err != nil {
		return err
	}
	if _, statErr := os.Stat(path); errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("%w: %s %q — create it first with `qunerve security badge new %s %s`",
			ErrBadgeNotFound, kind, name, kind, name)
	} else if statErr != nil {
		return fmt.Errorf("inspect %s: %w", path, statErr)
	}

	auth, err := loadIssuingAuthority(dom)
	if err != nil {
		return err
	}
	return issueOneBadge(dom, auth, kind, name, true)
}

// issueOneBadge mints a fresh identity for name and writes its badge.
//
// When replace is false the target must not exist (security badge new).
// When replace is true, the new badge is staged beside the old one under a
// temporary name, fsynced, and atomically renamed over it — the old badge is
// preserved on disk for the entire time the new one is being written.
func issueOneBadge(dom *Domain, auth *identity.Authority, kind layout.Kind, name string, replace bool) error {
	dep := dom.paths.Deployment()
	path, err := dep.Badge(kind, name)
	if err != nil {
		return err
	}
	if !replace {
		if _, statErr := os.Stat(path); statErr == nil {
			return fmt.Errorf("%w: %s", ErrBadgeExists, path)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("inspect %s: %w", path, statErr)
		}
	}

	armoured, err := buildBadge(auth, dom.Policy, kind, name)
	if err != nil {
		return err
	}

	if !replace {
		return writeFile(path, armoured, layout.SecretFileMode)
	}

	// Write-fsync-rename: the old badge at path is untouched until a
	// same-filesystem rename atomically replaces it.
	// writeTempThenRename uses a unique, freshly created name rather than a
	// predictable one — a fixed "<name>.reissue.tmp" path could be
	// pre-created by something else, and clearing it with a recursive
	// removal before writing would delete whatever that was, directory or
	// not.
	if err := writeTempThenRename(path, armoured, layout.SecretFileMode); err != nil {
		return err
	}
	dir, dirErr := dep.BadgeKindDir(kind)
	if dirErr != nil {
		return dirErr
	}
	return syncDir(dir)
}

// buildBadge mints every credential the domain's policy calls for and
// assembles a signed badge from them.
func buildBadge(auth *identity.Authority, policy Policy, kind layout.Kind, name string) ([]byte, error) {
	notAfter, err := auth.BadgeNotAfter()
	if err != nil {
		return nil, err
	}
	notBefore := time.Now().Add(-time.Hour)

	perms := natsidentity.RuntimePermissions()
	if kind == layout.KindOperator {
		perms = natsidentity.OperatorPermissions()
	}
	creds, err := auth.Trust.IssueUserCreds(perms, natspki.WithUserExpiry(notAfter))
	if err != nil {
		return nil, fmt.Errorf("issue %s credential: %w", kind, err)
	}

	payload := badge.Payload{
		Version:     badge.Version,
		Kind:        kind,
		Name:        name,
		Credentials: string(creds),
		NotBefore:   notBefore.Unix(),
		NotAfter:    notAfter.Unix(),
	}

	if policy.ClientAuthRequired {
		certPEM, keyPEM, err := auth.IssueClientCertificate(name, notAfter)
		if err != nil {
			return nil, err
		}
		payload.ClientCert, payload.ClientKey = string(certPEM), string(keyPEM)
	}
	// Only a sidecar peers (badge.Payload.validate rejects the combination
	// on an operator badge), so an operator is never offered one regardless
	// of policy.
	if policy.PeeringIdentities && kind == layout.KindSidecar {
		certPEM, keyPEM, err := auth.IssuePeeringCertificate(name, notAfter)
		if err != nil {
			return nil, err
		}
		payload.PeeringCert, payload.PeeringKey = string(certPEM), string(keyPEM)
	}

	armoured, err := auth.SignBadge(payload)
	if err != nil {
		return nil, fmt.Errorf("sign %s badge for %q: %w", kind, name, err)
	}
	return armoured, nil
}
