package badge

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"time"
)

// ErrCertificate reports an embedded certificate that fails validation.
var ErrCertificate = errors.New("badge certificate is not usable")

// Anchors are the trust roots a badge's embedded certificates are checked
// against. They are resolved separately, from the deployment tree — never
// from the badge, which would let a badge attest to its own certificates.
type Anchors struct {
	// BrokerCA verifies client certificates.
	BrokerCA *x509.CertPool
	// PeeringCA verifies peering certificates. It is a distinct trust root,
	// so a compromised broker certificate cannot impersonate a peer.
	PeeringCA *x509.CertPool
}

// peeringURI is the identity a peering certificate must carry for name.
// It mirrors identity.PeeringURI, which this package cannot import: identity
// holds signing keys and is closed to consumers.
func peeringURI(name string) string {
	return (&url.URL{Scheme: "spiffe", Host: "qunerve", Path: "/" + name}).String()
}

// clientAuthEKU and peeringEKU are exact usage sets, not minimums a
// certificate must include but the whole of what it may claim.
// A client certificate that also carried serverAuth would be presentable as
// a server; a peering certificate is exempt because a peer both dials and
// listens on the same identity.
var (
	clientAuthEKU = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	peeringEKU    = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
)

// ClientCertificate returns the badge's broker client certificate, verified.
//
// The badge signature proves the domain issued these bytes; it proves nothing
// about the certificate inside them. A badge signed for "api" could carry a
// certificate issued to "worker" and the signature would verify perfectly.
// Every property that matters is therefore checked here.
func (b *Badge) ClientCertificate(anchors Anchors, now time.Time) (tls.Certificate, error) {
	if !b.HasClientCertificate() {
		return tls.Certificate{}, fmt.Errorf("%w: this badge carries no client certificate", ErrCertificate)
	}
	return b.verifyPair(
		b.payload.ClientCert, b.payload.ClientKey,
		anchors.BrokerCA, "broker CA",
		clientAuthEKU, "", now,
	)
}

// PeeringCertificate returns the badge's peering identity, verified.
//
// Beyond the checks every embedded certificate gets, this one must name the
// same actor as the signed badge: its URI SAN has to be exactly
// spiffe://qunerve/<signed name>. Without that a badge signed for one sidecar
// could carry another's peering identity, and every other check would pass.
func (b *Badge) PeeringCertificate(anchors Anchors, now time.Time) (tls.Certificate, error) {
	if !b.HasPeeringIdentity() {
		return tls.Certificate{}, fmt.Errorf("%w: this badge carries no peering identity", ErrCertificate)
	}
	return b.verifyPair(
		b.payload.PeeringCert, b.payload.PeeringKey,
		anchors.PeeringCA, "peering CA",
		peeringEKU, peeringURI(b.payload.Name), now,
	)
}

// verifyPair validates one certificate and key pair.
//
// The order is deliberate: parse, then confirm the key matches the
// certificate, then chain, then validity, then role, then identity. Each step
// is cheap relative to the next, and a failure names what was wrong rather
// than surfacing later as an opaque handshake error.
func (b *Badge) verifyPair(
	certPEM, keyPEM string,
	roots *x509.CertPool, rootName string,
	wantEKU []x509.ExtKeyUsage,
	wantURI string,
	now time.Time,
) (tls.Certificate, error) {
	if roots == nil {
		return tls.Certificate{}, fmt.Errorf("%w: no %s was anchored to verify it against", ErrCertificate, rootName)
	}

	// 1. The key must match the certificate. tls.X509KeyPair performs exactly
	// this correspondence check, and refuses a pair that does not belong
	// together.
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("%w: certificate and key do not form a usable pair: %w", ErrCertificate, err)
	}
	leaf, err := parseLeaf(certPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	pair.Leaf = leaf

	// 2 and 3. Chain to the right anchor, within its validity window.
	// Verify checks expiry itself when given CurrentTime, so the two are one
	// call — but the errors are separated below so an expired certificate
	// does not read as an untrusted one. KeyUsages is ExtKeyUsageAny here
	// because Verify's own usage check is containment ("has at least this
	// one"); the exact-set requirement below is what actually enforces the
	// role, and it must run regardless of what Verify would have accepted.
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return tls.Certificate{}, fmt.Errorf("%w: valid %s to %s, which does not include now",
			ErrCertificate,
			leaf.NotBefore.UTC().Format(time.RFC3339),
			leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return tls.Certificate{}, fmt.Errorf("%w: does not chain to this domain's %s: %w", ErrCertificate, rootName, err)
	}

	// 4. The role — the exact set, not a minimum. A certificate carrying
	// clientAuth plus serverAuth would be presentable as a server wherever a
	// client certificate is expected; one carrying an EKU this package does
	// not recognize is refused rather than let through on the strength of
	// the ones it does.
	if err := requireExactEKU(leaf, wantEKU); err != nil {
		return tls.Certificate{}, err
	}

	// 5. The identity, for certificates that carry one. This is what binds an
	// embedded certificate to the badge's signed name.
	if wantURI != "" {
		if err := requireURI(leaf, wantURI); err != nil {
			return tls.Certificate{}, err
		}
	}
	return pair, nil
}

func parseLeaf(certPEM string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil {
		return nil, fmt.Errorf("%w: no PEM certificate block", ErrCertificate)
	}
	if block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%w: PEM block is %q, want CERTIFICATE", ErrCertificate, block.Type)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCertificate, err)
	}
	return leaf, nil
}

// requireURI insists the certificate names exactly the expected holder, and
// only that holder. A certificate carrying the expected URI alongside another
// would satisfy a containment check while still speaking for someone else.
func requireURI(leaf *x509.Certificate, want string) error {
	if len(leaf.URIs) != 1 {
		return fmt.Errorf("%w: it carries %d URI names, want exactly one (%s)", ErrCertificate, len(leaf.URIs), want)
	}
	if got := leaf.URIs[0].String(); got != want {
		return fmt.Errorf("%w: it identifies %q, but this badge was issued to %q",
			ErrCertificate, got, want)
	}
	return nil
}

// requireExactEKU insists a certificate's extended key usages are exactly
// want — no fewer, no more, and none the leaf claims that this package does
// not recognize.
//
// x509.Certificate.Verify's own KeyUsages check is containment: it accepts a
// certificate carrying the wanted usage among any others, including ones
// that grant a broader role than intended. That is the wrong question here.
// A client certificate that also carried serverAuth would be usable wherever
// a server certificate is expected, defeating the role distinction the badge
// relies on, so this checks the set is exactly right.
func requireExactEKU(leaf *x509.Certificate, want []x509.ExtKeyUsage) error {
	if len(leaf.UnknownExtKeyUsage) != 0 {
		return fmt.Errorf("%w: it carries %d extended key usage(s) this package does not recognize",
			ErrCertificate, len(leaf.UnknownExtKeyUsage))
	}
	if len(leaf.ExtKeyUsage) != len(want) {
		return fmt.Errorf("%w: it carries extended key usages %s, want exactly %s",
			ErrCertificate, usageSetName(leaf.ExtKeyUsage), usageSetName(want))
	}
	for _, w := range want {
		if !hasExtKeyUsage(leaf, w) {
			return fmt.Errorf("%w: it carries extended key usages %s, want exactly %s",
				ErrCertificate, usageSetName(leaf.ExtKeyUsage), usageSetName(want))
		}
	}
	return nil
}

func hasExtKeyUsage(leaf *x509.Certificate, want x509.ExtKeyUsage) bool {
	for _, got := range leaf.ExtKeyUsage {
		if got == want {
			return true
		}
	}
	return false
}

func usageSetName(usages []x509.ExtKeyUsage) string {
	if len(usages) == 0 {
		return "[]"
	}
	names := make([]string, len(usages))
	for i, u := range usages {
		names[i] = usageName(u)
	}
	return fmt.Sprintf("%v", names)
}

func usageName(u x509.ExtKeyUsage) string {
	switch u {
	case x509.ExtKeyUsageClientAuth:
		return "client authentication"
	case x509.ExtKeyUsageServerAuth:
		return "server authentication"
	default:
		return fmt.Sprintf("extended key usage %d", u)
	}
}
