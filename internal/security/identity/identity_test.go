package identity

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"

	"github.com/qunerve/qunerve/internal/natspki"
	"github.com/qunerve/qunerve/internal/security/badge"
	"github.com/qunerve/qunerve/internal/security/layout"
)

func newAuthority(t *testing.T) *Authority {
	t.Helper()
	a, err := NewAuthority()
	if err != nil {
		t.Fatalf("NewAuthority: %v", err)
	}
	return a
}

// Broker TLS and peering are separate trust roots, so a compromised broker
// certificate cannot impersonate a peer.
func TestBrokerAndPeeringCAsAreDistinct(t *testing.T) {
	a := newAuthority(t)

	peeringPool := x509.NewCertPool()
	if !peeringPool.AppendCertsFromPEM(a.PeeringCA.CertPEM) {
		t.Fatal("parse peering CA")
	}

	certPEM, _, err := a.IssueServerCertificate([]string{"localhost"})
	if err != nil {
		t.Fatalf("IssueServerCertificate: %v", err)
	}
	broker := parsePEM(t, certPEM)

	if _, err := broker.Verify(x509.VerifyOptions{
		Roots:     peeringPool,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err == nil {
		t.Fatal("a broker certificate verified against the peering CA; the two trust roots must not overlap")
	}
}

func TestPeeringCertificateNamesItsHolderNotALocation(t *testing.T) {
	a := newAuthority(t)
	expiry := time.Now().Add(BadgeLifetime)

	certPEM, _, err := a.IssuePeeringCertificate("api", expiry)
	if err != nil {
		t.Fatalf("IssuePeeringCertificate: %v", err)
	}
	cert := parsePEM(t, certPEM)

	if len(cert.URIs) != 1 || cert.URIs[0].String() != PeeringURI("api") {
		t.Errorf("URIs = %v, want [%s]", cert.URIs, PeeringURI("api"))
	}
	// No endpoint of any kind: peering verification reads the URI SAN and
	// never matches a dialed address.
	if len(cert.DNSNames) != 0 || len(cert.IPAddresses) != 0 {
		t.Errorf("peering certificate carries DNS %v / IP %v; it must carry no endpoint",
			cert.DNSNames, cert.IPAddresses)
	}
}

// A certificate issued for one actor must not be usable as another's, which
// is the whole of "consumed only by the sidecar with the same name".
func TestPeeringURIIsPerActor(t *testing.T) {
	if PeeringURI("api") == PeeringURI("worker") {
		t.Fatal("two actors share a peering identity URI")
	}
}

func TestClientCertificateCarriesClientAuthOnly(t *testing.T) {
	a := newAuthority(t)

	certPEM, _, err := a.IssueClientCertificate("api", time.Now().Add(BadgeLifetime))
	if err != nil {
		t.Fatalf("IssueClientCertificate: %v", err)
	}
	cert := parsePEM(t, certPEM)

	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("ExtKeyUsage = %v, want [clientAuth] only — a client certificate presentable as a server "+
			"would defeat the role checks badge verification relies on", cert.ExtKeyUsage)
	}
}

// Everything inside a badge expires with the badge. A certificate that
// expired first would leave a badge that still verifies but cannot connect.
func TestIssuedCertificatesHonourAnExactExpiry(t *testing.T) {
	a := newAuthority(t)
	expiry := time.Now().Add(37 * 24 * time.Hour).Truncate(time.Second)

	for _, tc := range []struct {
		name  string
		issue func() ([]byte, []byte, error)
	}{
		{"client", func() ([]byte, []byte, error) { return a.IssueClientCertificate("api", expiry) }},
		{"peering", func() ([]byte, []byte, error) { return a.IssuePeeringCertificate("api", expiry) }},
	} {
		certPEM, _, err := tc.issue()
		if err != nil {
			t.Fatalf("issue %s certificate: %v", tc.name, err)
		}
		if got := parsePEM(t, certPEM).NotAfter; !got.Equal(expiry) {
			t.Errorf("%s certificate NotAfter = %s, want exactly %s", tc.name, got, expiry)
		}
	}
}

// Bootstrap has no reissue command, so it takes the CA's exact expiry
// instant — not the same duration recomputed, which lands after the CA.
func TestBootstrapExpiresExactlyWithTheCA(t *testing.T) {
	a := newAuthority(t)

	if got, want := a.BootstrapNotAfter(), a.BrokerCA.NotAfter(); !got.Equal(want) {
		t.Fatalf("BootstrapNotAfter = %s, CA NotAfter = %s", got, want)
	}

	certPEM, _, err := a.IssueBootstrapClientCertificate()
	if err != nil {
		t.Fatalf("IssueBootstrapClientCertificate: %v", err)
	}
	cert := parsePEM(t, certPEM)
	if !cert.NotAfter.Equal(a.BrokerCA.NotAfter()) {
		t.Errorf("bootstrap certificate NotAfter = %s, want the CA's %s", cert.NotAfter, a.BrokerCA.NotAfter())
	}
	if cert.NotAfter.After(a.BrokerCA.NotAfter()) {
		t.Error("bootstrap certificate outlives the CA that signed it")
	}
	if got := time.Until(cert.NotAfter); got < LeafLifetime {
		t.Errorf("bootstrap certificate expires in %v, sooner than the %v renewal cycle it has no command to survive",
			got, LeafLifetime)
	}
}

func TestSigningKeyRoundTripsThroughPKCS8(t *testing.T) {
	a := newAuthority(t)

	keyPEM, err := EncodeSigningKey(a.BadgeSigningKey)
	if err != nil {
		t.Fatalf("EncodeSigningKey: %v", err)
	}
	if block, _ := pem.Decode(keyPEM); block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("signing key is not a PKCS#8 PEM block")
	}
	loaded, err := DecodeSigningKey(keyPEM)
	if err != nil {
		t.Fatalf("DecodeSigningKey: %v", err)
	}
	if !loaded.Equal(a.BadgeSigningKey) {
		t.Error("signing key did not survive the round trip")
	}

	verifierPEM, err := EncodeVerifier(a.BadgeVerifier())
	if err != nil {
		t.Fatalf("EncodeVerifier: %v", err)
	}
	block, _ := pem.Decode(verifierPEM)
	if block == nil || block.Type != "PUBLIC KEY" {
		t.Fatal("verifier is not a PKIX PEM block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse verifier: %v", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("verifier is %T, want ed25519.PublicKey", parsed)
	}
	if !pub.Equal(a.BadgeVerifier()) {
		t.Error("verifier does not match the signing key it was derived from")
	}
}

func TestServerCertificateRequiresSANs(t *testing.T) {
	a := newAuthority(t)
	if _, _, err := a.IssueServerCertificate(nil); err == nil {
		t.Fatal("issued a server certificate with no SANs; it could never be verified against any URL")
	}
}

func parsePEM(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("no PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

// An identity whose chain expires before it does looks valid right up to the
// moment it stops working, and fails as an opaque TLS error far from the
// cause. Issuance is refused instead, naming the only real remedy.
func TestIssuanceRefusesExpiryBeyondTheSigningCA(t *testing.T) {
	a := newAuthority(t)
	beyond := a.BrokerCA.NotAfter().Add(time.Hour)

	for _, tc := range []struct {
		name  string
		issue func() ([]byte, []byte, error)
	}{
		{"client certificate", func() ([]byte, []byte, error) {
			return a.IssueClientCertificate("api", beyond)
		}},
		{"peering certificate", func() ([]byte, []byte, error) {
			return a.IssuePeeringCertificate("api", a.PeeringCA.NotAfter().Add(time.Hour))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := tc.issue()
			if !errors.Is(err, ErrAuthorityExpiring) {
				t.Fatalf("err = %v, want ErrAuthorityExpiring", err)
			}
			if !strings.Contains(err.Error(), "new security domain") {
				t.Errorf("error does not name the remedy: %v", err)
			}
		})
	}
}

// A badge expiry is computed, not supplied, so the check has to happen where
// it is computed — before any identity is minted.
func TestBadgeNotAfterRefusesNearDomainExpiry(t *testing.T) {
	healthy := newAuthority(t)
	notAfter, err := healthy.BadgeNotAfter()
	if err != nil {
		t.Fatalf("BadgeNotAfter on a fresh domain: %v", err)
	}
	if notAfter.After(healthy.BrokerCA.NotAfter()) {
		t.Error("badge expiry exceeds the broker CA")
	}
	if notAfter.After(healthy.PeeringCA.NotAfter()) {
		t.Error("badge expiry exceeds the peering CA")
	}

	// A domain whose CA expires sooner than a badge would cannot issue one.
	// Shortening the badge instead would hide that the authority is ending.
	expiring, err := NewAuthority()
	if err != nil {
		t.Fatal(err)
	}
	shortCA, err := natspki.GenerateCA(natspki.WithCALifetime(24 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	expiring.BrokerCA = shortCA

	if _, err := expiring.BadgeNotAfter(); !errors.Is(err, ErrAuthorityExpiring) {
		t.Fatalf("err = %v, want ErrAuthorityExpiring", err)
	}
}

// SignBadge closes the loop between the two packages: identity holds the key
// and signs, badge encodes and verifies. Neither can do the other's job.
func TestSignBadgeProducesAVerifiableBadge(t *testing.T) {
	a := newAuthority(t)
	notAfter, err := a.BadgeNotAfter()
	if err != nil {
		t.Fatal(err)
	}

	clientCert, clientKey, err := a.IssueClientCertificate("api", notAfter)
	if err != nil {
		t.Fatal(err)
	}
	peeringCert, peeringKey, err := a.IssuePeeringCertificate("api", notAfter)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := a.Trust.IssueUserCreds(jwt.Permissions{}, natspki.WithUserExpiry(notAfter))
	if err != nil {
		t.Fatal(err)
	}

	armoured, err := a.SignBadge(badge.Payload{
		Version:     badge.Version,
		Kind:        layout.KindSidecar,
		Name:        "api",
		Credentials: string(creds),
		ClientCert:  string(clientCert),
		ClientKey:   string(clientKey),
		PeeringCert: string(peeringCert),
		PeeringKey:  string(peeringKey),
		NotBefore:   time.Now().Add(-time.Hour).Unix(),
		NotAfter:    notAfter.Unix(),
	})
	if err != nil {
		t.Fatalf("SignBadge: %v", err)
	}

	tok, err := badge.Parse(armoured)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	b, err := tok.Verify(a.BadgeVerifier(), time.Now())
	if err != nil {
		t.Fatalf("Verify against this domain's verifier: %v", err)
	}
	if err := b.RequireName("api"); err != nil {
		t.Errorf("RequireName: %v", err)
	}
	if err := b.RequireKind(layout.KindSidecar); err != nil {
		t.Errorf("RequireKind: %v", err)
	}

	// Both embedded certificates must pass consumer validation against this
	// domain's own anchors.
	brokerPool := x509.NewCertPool()
	if !brokerPool.AppendCertsFromPEM(a.BrokerCA.CertPEM) {
		t.Fatal("parse broker CA")
	}
	peeringPool := x509.NewCertPool()
	if !peeringPool.AppendCertsFromPEM(a.PeeringCA.CertPEM) {
		t.Fatal("parse peering CA")
	}
	anchors := badge.Anchors{BrokerCA: brokerPool, PeeringCA: peeringPool}

	if _, err := b.ClientCertificate(anchors, time.Now()); err != nil {
		t.Errorf("ClientCertificate: %v", err)
	}
	if _, err := b.PeeringCertificate(anchors, time.Now()); err != nil {
		t.Errorf("PeeringCertificate: %v", err)
	}
}

// A badge from one domain must not verify against another's verifier, even
// though both are well-formed Ed25519 badges.
func TestBadgeDoesNotVerifyAcrossDomains(t *testing.T) {
	a, other := newAuthority(t), newAuthority(t)
	notAfter, err := a.BadgeNotAfter()
	if err != nil {
		t.Fatal(err)
	}
	creds, err := a.Trust.IssueUserCreds(jwt.Permissions{})
	if err != nil {
		t.Fatal(err)
	}
	armoured, err := a.SignBadge(badge.Payload{
		Version:     badge.Version,
		Kind:        layout.KindOperator,
		Name:        "local",
		Credentials: string(creds),
		NotBefore:   time.Now().Add(-time.Hour).Unix(),
		NotAfter:    notAfter.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := badge.Parse(armoured)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tok.Verify(other.BadgeVerifier(), time.Now()); !errors.Is(err, badge.ErrSignature) {
		t.Fatalf("err = %v, want badge.ErrSignature", err)
	}
}
