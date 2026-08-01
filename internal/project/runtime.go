package project

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/qunerve/qunerve/internal/auth/badge"
	"github.com/qunerve/qunerve/internal/core/payload"
)

// RuntimeConfig combines the file schema's deployment-wide and per-sidecar
// fields with every credential and trust artifact produced by the scoped
// project loader, held in memory
// and never written. compose.NewRuntime consumes this rather than a file
// path, so nothing downstream of it ever re-derives an auth-material
// location on its own.
type RuntimeConfig struct {
	NodeID              string
	IPCSocketPath       string
	BrokerType          string
	BrokerURL           string
	ConnectionTimeoutMs int
	// MaxPayloadBytes is the configured limit on application payloads. The
	// runtime resolves the enforced limit from this and the connected
	// broker's own maximum, taking the smaller.
	MaxPayloadBytes int
	Tracing         TracingDeclaration
	Peering         ResolvedPeering

	// NATSCredentials is this runtime's NATS .creds content (JWT + NKey
	// seed), taken from the sidecar's own badge. Nil under auth: none.
	NATSCredentials []byte
	// ServerCA verifies the broker's TLS certificate. Nil under
	// auth: none.
	ServerCA *x509.CertPool
	// ClientCertificate is presented to the broker when this deployment's
	// policy requires client authentication. Nil otherwise.
	ClientCertificate *tls.Certificate

	// Identity is this sidecar's own signing identity and the anchor that
	// verifies its peers', used to state who is calling on every invocation.
	// It is resolved whenever the domain's policy issues identities, whether
	// or not this sidecar enables direct peering: a broker-only sidecar signs
	// its calls too, and resolving identity only alongside a peering listener
	// would leave it unable to. Nil when the domain issues no identities.
	Identity *ResolvedIdentity
	// RequireCallerIdentity refuses an inbound invocation that carries no
	// caller assertion, rather than delivering it as unverified. An assertion
	// that is present and invalid is refused either way.
	RequireCallerIdentity bool
}

// ResolvedIdentity is the certificate a sidecar signs with and the authority
// its peers' certificates must chain to. Peering consumes the same material
// for its mutual-TLS handshake; it is resolved once and shared rather than
// resolved per consumer, so the identity a sidecar authenticates as and the
// one it asserts cannot diverge.
type ResolvedIdentity struct {
	CA          *x509.CertPool
	Certificate tls.Certificate
}

// ResolvedPeering is SidecarConfig's peering: block plus the identity
// material a peering certificate supplies when the domain's policy issues
// one.
type ResolvedPeering struct {
	Enabled           bool
	ListenAddr        string
	AdvertiseAddr     string
	DrainDeadlineMs   int
	MaxConnections    int
	MaxStreamsPerPeer int
	MaxMessageBytes   int
	// TLS is nil unless the domain's policy issues peering identities.
	// Peering runs unauthenticated, trusted-networks-only when nil —
	// today's plaintext behavior, preserved rather than silently upgraded.
	TLS *ResolvedPeeringTLS
}

// ResolvedPeeringTLS is the mutual-TLS material a peering certificate
// supplies: a trust anchor deliberately separate from the broker's own
// trust anchor, and this sidecar's own identity.
type ResolvedPeeringTLS struct {
	CA          *x509.CertPool
	Certificate tls.Certificate
}

// ErrRuntimeConfig reports that a Resolved cannot be turned into a
// RuntimeConfig — a caller error (the wrong scope, or a sidecar whose own
// declaration exceeds what the domain's policy issues), not a fault in the
// resolved project itself.
var ErrRuntimeConfig = errors.New("cannot build a runtime configuration")

// BuildRuntimeConfig combines a Resolved project — produced by Load with
// SidecarScope(sidecar.Node.ID) — with that sidecar's own declaration into
// the configuration compose.NewRuntime consumes. now is the reference time
// for the embedded-certificate re-verification this performs; Load has
// already verified the badge as a whole, but neither its client nor its
// peering certificate survives that call as a value, so recovering the
// tls.Certificate to hand to compose.NewRuntime means verifying it again.
//
// sidecar is trusted only after validate() and a name match against the
// badge Load actually resolved: nothing prevents a caller from passing a
// Resolved built for one sidecar alongside another's declaration, and
// without this check the mismatch would build a RuntimeConfig naming one
// node's identity as though it belonged to a different one.
//
// It is also the one place a sidecar's own peering.enabled is cross-checked
// against what the domain actually issued: a sidecar wanting peering in a
// domain whose policy does not issue peering identities is refused here,
// by name, rather than left to fail opaquely inside compose.NewRuntime.
func BuildRuntimeConfig(resolved *Resolved, sidecar SidecarConfig, now time.Time) (*RuntimeConfig, error) {
	if err := sidecar.validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRuntimeConfig, err)
	}
	// The payload limit is deployment-wide but the peering bound is
	// per-sidecar, so this is the first point both are known: a sidecar
	// whose peering bound cannot carry the deployment's payloads is
	// refused by name here rather than resolving to a silently smaller
	// limit inside compose.NewRuntime.
	if sidecar.Peering.Enabled && sidecar.Peering.MaxMessageBytes != 0 {
		if err := payload.ValidateConfigured(
			int64(resolved.Deployment.effectiveMaxPayloadBytes()),
			int64(sidecar.Peering.MaxMessageBytes),
		); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRuntimeConfig, err)
		}
	}

	rc := &RuntimeConfig{
		NodeID:              sidecar.Node.ID,
		IPCSocketPath:       sidecar.Node.IPCSocketPath,
		BrokerType:          resolved.Deployment.effectiveBrokerType(),
		BrokerURL:           resolved.Deployment.Broker.ClientURL,
		ConnectionTimeoutMs: resolved.Deployment.effectiveConnectionTimeoutMs(),
		MaxPayloadBytes:     resolved.Deployment.effectiveMaxPayloadBytes(),
		Tracing:             resolved.Deployment.Tracing,
		// Deployment-wide: callers and callees must agree on whether an
		// unasserted call is admitted, so this is not a per-sidecar setting.
		RequireCallerIdentity: resolved.Deployment.CallerIdentity.Required,
		Peering: ResolvedPeering{
			Enabled:           sidecar.Peering.Enabled,
			ListenAddr:        sidecar.Peering.ListenAddr,
			AdvertiseAddr:     sidecar.Peering.AdvertiseAddr,
			DrainDeadlineMs:   sidecar.Peering.DrainDeadlineMs,
			MaxConnections:    sidecar.Peering.MaxConnections,
			MaxStreamsPerPeer: sidecar.Peering.MaxStreamsPerPeer,
			MaxMessageBytes:   sidecar.Peering.MaxMessageBytes,
		},
	}

	if resolved.Insecure {
		return rc, nil
	}
	if resolved.SidecarBadge == nil {
		return nil, fmt.Errorf("%w: Resolved was not produced with SidecarScope", ErrRuntimeConfig)
	}
	b := resolved.SidecarBadge
	if err := b.RequireName(sidecar.Node.ID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRuntimeConfig, err)
	}

	rc.NATSCredentials = b.Credentials()
	rc.ServerCA = resolved.Anchors.ServerCA
	if b.HasClientCertificate() {
		cert, err := b.ClientCertificate(badgeAnchors(resolved.Anchors), now)
		if err != nil {
			return nil, err
		}
		rc.ClientCertificate = &cert
	}

	// The signing identity is resolved from the badge whenever the domain
	// issues one, independently of this sidecar's own peering setting: a
	// sidecar that reaches every callee through the broker still states who
	// it is on each call, and deriving the identity from the peering block
	// alone would leave exactly that deployment unable to sign.
	if b.HasPeeringIdentity() {
		cert, err := b.PeeringCertificate(badgeAnchors(resolved.Anchors), now)
		if err != nil {
			return nil, err
		}
		rc.Identity = &ResolvedIdentity{CA: resolved.Anchors.PeeringCA, Certificate: cert}
	}

	if sidecar.Peering.Enabled {
		if rc.Identity == nil {
			return nil, fmt.Errorf(`%w: %s declares peering.enabled: true, but this domain's policy `+
				`does not issue peering identities (peering_identities: false)`,
				ErrRuntimeConfig, sidecar.Node.ID)
		}
		rc.Peering.TLS = &ResolvedPeeringTLS{CA: rc.Identity.CA, Certificate: rc.Identity.Certificate}
	}

	return rc, nil
}

func badgeAnchors(a Anchors) badge.Anchors {
	return badge.Anchors{BrokerCA: a.ServerCA, PeeringCA: a.PeeringCA}
}
