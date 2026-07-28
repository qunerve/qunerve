package project

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/qunerve/qunerve/internal/security/badge"
	"github.com/qunerve/qunerve/internal/security/layout"
)

// ErrBadgeMissing reports the ordinary, expected case: a declared actor
// with no badge yet. It names the exact command that fixes it rather than
// a generic not-found.
var ErrBadgeMissing = errors.New("badge does not exist")

// ErrIdentitySetMismatch reports a badge whose embedded certificates do not
// match the domain's TLS issuance policy exactly. A badge carrying a
// certificate the policy did not call for is
// as wrong as one missing a certificate it did: both mean the badge came
// from a domain other than the one this project is bound to, or from a
// tampered tree.
var ErrIdentitySetMismatch = errors.New("badge identity set does not match the domain's issuance policy")

// LoadSidecarConfig reads and validates one sidecar's own declaration —
// sidecars/<name>.yaml — including the requirement that node.id equals the
// filename. It is exported for callers that need the
// sidecar's own settings alongside its resolved badge: `sidecar start`
// needs both to build a RuntimeConfig via BuildRuntimeConfig, and
// resolveSidecarBadge below is this function plus badge resolution.
func LoadSidecarConfig(projectDir, name string) (SidecarConfig, error) {
	if !layout.ValidName(name) {
		return SidecarConfig{}, fmt.Errorf("invalid sidecar name %q", name)
	}
	sidecarPath := filepath.Join(projectDir, "sidecars", name+".yaml")
	var cfg SidecarConfig
	if err := decodeStrict(sidecarPath, &cfg); err != nil {
		return SidecarConfig{}, fmt.Errorf("%s: %w", sidecarPath, err)
	}
	if err := cfg.validate(); err != nil {
		return SidecarConfig{}, fmt.Errorf("%s: %w", sidecarPath, err)
	}
	// Check 1: node.id equals the filename.
	if cfg.Node.ID != name {
		return SidecarConfig{}, fmt.Errorf("%s: node.id %q does not match the filename %q", sidecarPath, cfg.Node.ID, name)
	}
	return cfg, nil
}

// resolveSidecarBadge loads one sidecar's declaration, then resolves and
// verifies the matching badge and its embedded identity material.
func resolveSidecarBadge(projectDir string, dep layout.Deployment, name string, policy tlsPolicy, anchors Anchors, now time.Time) (*badge.Badge, error) {
	if _, err := LoadSidecarConfig(projectDir, name); err != nil {
		return nil, err
	}
	return resolveBadge(dep, layout.KindSidecar, name, policy, anchors, now)
}

// resolveOperatorBadge resolves and verifies one named operator's badge
// (checks 2–5; there is no declaration file to check 1 against, since
// nothing declares an operator the way sidecars/*.yaml declares a sidecar).
func resolveOperatorBadge(dep layout.Deployment, name string, policy tlsPolicy, anchors Anchors, now time.Time) (*badge.Badge, error) {
	if !layout.ValidName(name) {
		return nil, fmt.Errorf("invalid operator name %q", name)
	}
	return resolveBadge(dep, layout.KindOperator, name, policy, anchors, now)
}

// resolveBadge performs the badge checks shared by sidecar and operator badges.
func resolveBadge(dep layout.Deployment, kind layout.Kind, name string, policy tlsPolicy, anchors Anchors, now time.Time) (*badge.Badge, error) {
	path, err := dep.Badge(kind, name)
	if err != nil {
		return nil, err
	}

	// Check 2: the badge exists. This is the ordinary case — declared but
	// not yet issued — so the error names the fix rather than reporting a
	// fault.
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf(`%w: %s %q

  expected: %s

  create it in the security domain:
    qunerve security badge new %s %s`,
			ErrBadgeMissing, kind, name, path, kind, name)
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	// Check 3: verifies against the anchored verifier, is unexpired, and —
	// checked next — has the right kind.
	tok, err := badge.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	b, err := tok.Verify(anchors.BadgeVerifier, now)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := b.RequireKind(kind); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// Check 4: the signed name matches. This is what makes a renamed file
	// useless — filenames alone would let api.badge be copied to
	// worker.badge, handing worker another identity.
	if err := b.RequireName(name); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// Check 5: the identity set matches the policy snapshot exactly.
	if err := requireIdentitySet(b, kind, policy); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	// The signature proves the domain issued these bytes; it proves nothing
	// about what is inside them. Every embedded certificate
	// the badge claims to carry is checked on its own before this badge is
	// handed back as usable.
	certAnchors := badge.Anchors{BrokerCA: anchors.ServerCA, PeeringCA: anchors.PeeringCA}
	if b.HasClientCertificate() {
		if _, err := b.ClientCertificate(certAnchors, now); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	if b.HasPeeringIdentity() {
		if _, err := b.PeeringCertificate(certAnchors, now); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return b, nil
}

// requireIdentitySet is check 5. Only a sidecar peers — an operator badge
// never carries a peering identity regardless of policy, which
// badge.Payload's own validation already guarantees at issuance, and this
// check confirms again on the consuming side.
func requireIdentitySet(b *badge.Badge, kind layout.Kind, policy tlsPolicy) error {
	if b.HasClientCertificate() != policy.ClientAuthRequired {
		return fmt.Errorf("%w: client certificate presence does not match this deployment's policy (client_auth_required=%t)",
			ErrIdentitySetMismatch, policy.ClientAuthRequired)
	}
	wantPeering := kind == layout.KindSidecar && policy.PeeringIdentities
	if b.HasPeeringIdentity() != wantPeering {
		return fmt.Errorf("%w: peering identity presence does not match this deployment's policy (peering_identities=%t, kind=%s)",
			ErrIdentitySetMismatch, policy.PeeringIdentities, kind)
	}
	return nil
}
