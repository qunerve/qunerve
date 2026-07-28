package project

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/qunerve/qunerve/internal/security/layout"
)

// Anchors are the public trust roots resolved from a deployment's root: the
// badge verifier and the two certificate authorities. They are read once
// per Load and never taken from a badge, which would let a badge attest to
// its own trust.
type Anchors struct {
	BadgeVerifier ed25519.PublicKey
	ServerCA      *x509.CertPool
	PeeringCA     *x509.CertPool
}

func loadAnchors(dep layout.Deployment) (Anchors, error) {
	verifierPEM, err := os.ReadFile(dep.TrustBadgeSigningPub())
	if err != nil {
		return Anchors{}, fmt.Errorf("read %s: %w", dep.TrustBadgeSigningPub(), err)
	}
	verifier, err := decodeVerifier(verifierPEM)
	if err != nil {
		return Anchors{}, fmt.Errorf("%s: %w", dep.TrustBadgeSigningPub(), err)
	}

	serverPool, err := loadCertPool(dep.TrustCA())
	if err != nil {
		return Anchors{}, err
	}
	peeringPool, err := loadCertPool(dep.TrustPeeringCA())
	if err != nil {
		return Anchors{}, err
	}

	return Anchors{BadgeVerifier: verifier, ServerCA: serverPool, PeeringCA: peeringPool}, nil
}

// loadCertPool reads exactly one CA certificate from path. A trust anchor
// file is not a bundle: AppendCertsFromPEM happily accepts several
// concatenated certificates and trusts all of them, so a second block —
// appended by mistake or slipped in by tampering — would silently widen
// what this deployment trusts. Rejecting anything past the first PEM block
// keeps the anchor to exactly what the domain issued.
func loadCertPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: does not contain a certificate", path)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%s: contains more than one certificate; a trust anchor must be exactly one", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, nil
}

// decodeVerifier reads a PKIX PEM Ed25519 public key.
//
// This duplicates internal/security/identity.DecodeVerifier rather than
// importing it: identity holds signing keys and is closed to project-side
// code, and a verifier is nothing but a public key — small enough that
// crossing that boundary for it would cost more than it saves.
func decodeVerifier(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("got %T, want ed25519.PublicKey", parsed)
	}
	return key, nil
}

// ErrCertificateProblem reports that the broker's server certificate — never
// its private key, which this package never opens — is not usable:
// unreadable, unparsable, untrusted, expired, or not valid for the host the
// project declares.
var ErrCertificateProblem = errors.New("broker certificate is not usable")

// verifyServerCertificate parses the broker's public certificate and checks
// it chains to the anchored server CA, is currently valid, and covers host.
//
// It is deliberately the public-only half of production verification:
// broker/keypair/server-key.pem is never opened on this path. Confirming the
// key still matches the certificate is a separate concern, reserved for
// broker start, security cert reissue, and security status — commands that
// legitimately use the key — never for every command that merely connects.
func verifyServerCertificate(dep layout.Deployment, host string, now time.Time, anchors Anchors) error {
	certPath := dep.BrokerKeypair().Cert()
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("%w: read %s: %v", ErrCertificateProblem, certPath, err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("%w: %s is not valid PEM", ErrCertificateProblem, certPath)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCertificateProblem, err)
	}

	// Chain and validity window in one call. The chain check is not
	// redundant with the TLS handshake to come: it catches another domain's
	// certificate dropped into the tree, which a SAN check alone would
	// accept, and it fails here with a clear message instead of an opaque
	// handshake error later.
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       anchors.ServerCA,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("%w: does not chain to this domain's trust anchor, or is outside its validity window: %v",
			ErrCertificateProblem, err)
	}

	if err := leaf.VerifyHostname(host); err != nil {
		return certificateHostError(leaf, host)
	}
	return nil
}

// certificateHostError reports a URL the certificate does not cover, naming
// the fix: the SAN list is sealed inside the certificate's signature, so
// reaching the broker by a new name requires reissuing it in the domain.
func certificateHostError(leaf *x509.Certificate, host string) error {
	covers := make([]string, 0, len(leaf.DNSNames)+len(leaf.IPAddresses))
	covers = append(covers, leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		covers = append(covers, ip.String())
	}
	return fmt.Errorf(`%w: client_url host %q is not covered by the certificate

  certificate covers: %s

  add it to broker.certificate_sans in the security domain that issued this
  deployment, then reissue:

    $EDITOR security.yaml        # broker.certificate_sans only — tls is immutable
    qunerve security cert reissue`,
		ErrCertificateProblem, host, strings.Join(covers, ", "))
}
