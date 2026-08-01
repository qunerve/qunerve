package embedded

import (
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/qunerve/qunerve/internal/auth/badge"
	"github.com/qunerve/qunerve/internal/auth/layout"
	"github.com/qunerve/qunerve/internal/project"
)

// TrustMaterial is the public trust anchors a badge is checked against:
// the domain's badge verifier and its two certificate authorities. All
// three are ordinary public material — read from a mounted bundle/
// tree's trust/ directory — never from a domain's authority/, which this
// package has no way to reach.
type TrustMaterial struct {
	BadgeVerifier ed25519.PublicKey
	ServerCA      *x509.CertPool
	PeeringCA     *x509.CertPool
}

type securityKind int

const (
	securityUnset securityKind = iota
	securityInsecure
	securityBadge
)

// SecuritySource selects how NewClient authenticates to the broker.
// It has exactly two constructors and no other way to build one: the zero
// value is deliberately unusable, so
// Options.Security cannot be left unset and silently run plaintext by
// accident.
type SecuritySource struct {
	kind  securityKind
	badge []byte
	trust TrustMaterial
}

// Insecure is the security: none equivalent: plaintext, anonymous, and
// named so it cannot be reached for by accident.
func Insecure() SecuritySource {
	return SecuritySource{kind: securityInsecure}
}

// FromBadge builds a SecuritySource from a sidecar badge and the trust
// anchors it is checked against — typically read from a mounted
// bundle/ tree's badges/sidecar/<name>.badge and trust/ files.
// Resolution validates the badge signature, kind, lifetime, identity, and
// embedded certificates. NewClient therefore fails at construction rather
// than at first connect.
func FromBadge(badgeBytes []byte, trust TrustMaterial) SecuritySource {
	return SecuritySource{kind: securityBadge, badge: badgeBytes, trust: trust}
}

// resolve verifies the badge (when this is a badge source) and fills in
// rc.NodeID plus its credential and trust fields. declaredNodeID is
// Options.NodeID exactly as the caller left it — possibly empty — and
// instanceID is Options.Info.InstanceID, already guaranteed non-empty by
// NewClient. now is the reference time for the embedded-certificate
// checks.
//
// NodeID resolution belongs here, not in a generic default computed before
// the security source is known: a badge names its holder, so an unset
// declaredNodeID defaults to the badge's own verified name — the only name
// it could ever match — while an explicit one is cross-checked against it
// rather than defaulted. Insecure has no badge to name it from, so it
// falls back to an instance-derived name instead.
func (s SecuritySource) resolve(rc *project.RuntimeConfig, declaredNodeID, instanceID string, now time.Time) error {
	switch s.kind {
	case securityUnset:
		return errors.New("Security is required — call embedded.Insecure() or embedded.FromBadge(...)")
	case securityInsecure:
		rc.NodeID = defaultNodeID(declaredNodeID, instanceID)
		return nil
	case securityBadge:
		if s.trust.BadgeVerifier == nil || s.trust.ServerCA == nil || s.trust.PeeringCA == nil {
			return errors.New("qunerve: embedded badge: TrustMaterial is incomplete — " +
				"BadgeVerifier, ServerCA, and PeeringCA are all required")
		}
		tok, err := badge.Parse(s.badge)
		if err != nil {
			return fmt.Errorf("qunerve: embedded badge: %w", err)
		}
		b, err := tok.Verify(s.trust.BadgeVerifier, now)
		if err != nil {
			return fmt.Errorf("qunerve: embedded badge: %w", err)
		}
		if err := b.RequireKind(layout.KindSidecar); err != nil {
			return fmt.Errorf("qunerve: embedded badge: %w", err)
		}
		// An unset NodeID adopts the badge's own verified name — nothing
		// else it could ever match. An explicit one is cross-checked, not
		// overridden: a badge issued to "api" loaded under a declared
		// NodeID of "worker" must be refused, not silently renamed.
		if declaredNodeID == "" {
			rc.NodeID = b.Name()
		} else if err := b.RequireName(declaredNodeID); err != nil {
			return fmt.Errorf("qunerve: embedded badge: %w", err)
		} else {
			rc.NodeID = declaredNodeID
		}

		anchors := badge.Anchors{BrokerCA: s.trust.ServerCA, PeeringCA: s.trust.PeeringCA}
		rc.NATSCredentials = b.Credentials()
		rc.ServerCA = s.trust.ServerCA
		if b.HasClientCertificate() {
			cert, err := b.ClientCertificate(anchors, now)
			if err != nil {
				return fmt.Errorf("qunerve: embedded badge: %w", err)
			}
			rc.ClientCertificate = &cert
		}
		// The signature covers the peering certificate but does not validate
		// it, so it is checked here whenever the badge carries one, exactly
		// the way internal/project's own resolveBadge checks every embedded
		// certificate unconditionally rather than only the ones a caller
		// happens to use.
		//
		// The verified certificate is then kept as this runtime's signing
		// identity. Embedded mode has no peering option of its own, but
		// caller identity does not depend on peering: an embedded
		// application reaches every callee through the broker and must still
		// state who it is on each call. Validating the certificate and
		// discarding it would leave embedded mode unable to sign while
		// sidecar mode, resolving the same badge through
		// internal/project, could.
		if b.HasPeeringIdentity() {
			cert, err := b.PeeringCertificate(anchors, now)
			if err != nil {
				return fmt.Errorf("qunerve: embedded badge: %w", err)
			}
			rc.Identity = &project.ResolvedIdentity{CA: s.trust.PeeringCA, Certificate: cert}
		}
		return nil
	default:
		return fmt.Errorf("qunerve: unknown security source")
	}
}

// defaultNodeID is Insecure's NodeID fallback when declared is empty:
// ephemeral by design, since an unnamed insecure embedded node is
// identified by its instance, not a stable name. instanceID is arbitrarily
// short in principle (a caller may preset Info.InstanceID), hence the
// bound.
func defaultNodeID(declared, instanceID string) string {
	if declared != "" {
		return declared
	}
	prefix := instanceID
	if len(prefix) > 8 {
		prefix = prefix[:8]
	}
	return "embedded-" + prefix
}

// requiredScheme is the URL scheme Options.Security requires. Plaintext
// security requires nats:// and badge security requires tls://, so the
// security source and endpoint transport can never disagree.
func (s SecuritySource) requiredScheme() string {
	if s.kind == securityInsecure {
		return "nats"
	}
	return "tls"
}
