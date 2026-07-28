package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/qunerve/qunerve/internal/natsidentity"
	"github.com/qunerve/qunerve/internal/natspki"
	"github.com/qunerve/qunerve/internal/security/badge"
)

// Identity and authority lifetimes.
const (
	// CALifetime is long because rotating an authority means replacing the
	// domain: every badge and certificate under it was signed by this key.
	CALifetime = 5 * 365 * 24 * time.Hour

	// LeafLifetime covers everything with a reissue command behind it — the
	// broker's server certificate and every badge.
	LeafLifetime = 90 * 24 * time.Hour

	// BadgeLifetime matches LeafLifetime deliberately. Everything inside a
	// badge expires with the badge, so one reissue refreshes all of it and a
	// holder has exactly one expiry to reason about.
	BadgeLifetime = LeafLifetime
)

// spiffeTrustDomain is the authority component of a peering identity URI.
// Peering verification reads the URI SAN to learn who a peer is; it never
// matches it against a dialed address, which is why a peering certificate
// carries no endpoint.
const spiffeTrustDomain = "qunerve"

// Authority is the complete signing material of one security domain. It is
// created once, persisted under authority/, and never rotated.
type Authority struct {
	// BrokerCA signs the broker's server certificate and, when the domain's
	// policy requires them, client certificates.
	BrokerCA *natspki.CA
	// PeeringCA is a separate trust root so a compromised broker certificate
	// cannot impersonate a peer.
	PeeringCA *natspki.CA
	// Trust is the NATS operator, system account, and deployment account.
	Trust *natspki.Trust
	// BadgeSigningKey signs badges. Its public half becomes the verifier
	// published under trust/.
	BadgeSigningKey ed25519.PrivateKey
}

// NewAuthority generates a complete, self-contained authority. It takes no
// deployment input of any kind — no name, no URL, no certificate names —
// because nothing it produces depends on a deployment.
func NewAuthority() (*Authority, error) {
	brokerCA, err := natspki.GenerateCA(natspki.WithCALifetime(CALifetime))
	if err != nil {
		return nil, fmt.Errorf("generate broker CA: %w", err)
	}
	peeringCA, err := natspki.GenerateCA(natspki.WithCALifetime(CALifetime))
	if err != nil {
		return nil, fmt.Errorf("generate peering CA: %w", err)
	}
	trust, err := natspki.GenerateTrust()
	if err != nil {
		return nil, fmt.Errorf("generate NATS trust: %w", err)
	}
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate badge-signing key: %w", err)
	}
	return &Authority{
		BrokerCA:        brokerCA,
		PeeringCA:       peeringCA,
		Trust:           trust,
		BadgeSigningKey: signingKey,
	}, nil
}

// BadgeVerifier is the public half of the badge-signing key — the value
// published as trust/badge-signing.pub and the only thing a consumer needs to
// verify a badge.
func (a *Authority) BadgeVerifier() ed25519.PublicKey {
	return a.BadgeSigningKey.Public().(ed25519.PublicKey)
}

// ErrAuthorityExpiring reports that a requested expiry falls after the CA
// that would sign it. Issuance is refused rather than silently shortened: a
// certificate whose chain expires before it does looks valid right up to the
// moment it stops working, and the failure surfaces as an opaque TLS error
// far from its cause.
var ErrAuthorityExpiring = errors.New("security domain is too close to expiry to issue new identities")

// withinAuthority refuses any expiry that would outlive its signing CA.
//
// The remedy is never a shorter certificate. A domain whose CA expires in a
// week cannot usefully issue a ninety-day badge, and issuing a seven-day one
// would hide the real problem: the authority itself is ending.
func withinAuthority(ca *natspki.CA, notAfter time.Time, subject string) error {
	caExpiry := ca.NotAfter()
	if !notAfter.After(caExpiry) {
		return nil
	}
	return fmt.Errorf("%w\n\n"+
		"  issuing %q would expire %s, after the signing authority expires %s.\n"+
		"  Its chain would break before the identity did.\n\n"+
		"  Create a new security domain and rebind; a domain's CA is never rotated.",
		ErrAuthorityExpiring, subject,
		notAfter.UTC().Format(time.RFC3339), caExpiry.UTC().Format(time.RFC3339))
}

// BadgeNotAfter is the expiry a badge issued now would carry, or an error if
// the domain is too close to expiry to issue one at all. Everything inside a
// badge takes this exact instant.
func (a *Authority) BadgeNotAfter() (time.Time, error) {
	notAfter := time.Now().Add(BadgeLifetime)
	if err := withinAuthority(a.BrokerCA, notAfter, "badge"); err != nil {
		return time.Time{}, err
	}
	// A peering certificate is signed by the other CA, so both must cover it.
	if err := withinAuthority(a.PeeringCA, notAfter, "badge peering identity"); err != nil {
		return time.Time{}, err
	}
	return notAfter, nil
}

// IssueServerCertificate issues the broker's TLS certificate for the given
// subject alternative names. It carries serverAuth only: a certificate that
// could also authenticate as a client would blur the distinction the badge
// validation relies on.
func (a *Authority) IssueServerCertificate(sans []string) (certPEM, keyPEM []byte, err error) {
	if len(sans) == 0 {
		return nil, nil, errors.New("issue server certificate: no certificate SANs given")
	}
	notAfter := time.Now().Add(LeafLifetime)
	if err := withinAuthority(a.BrokerCA, notAfter, "broker server certificate"); err != nil {
		return nil, nil, err
	}
	return a.BrokerCA.IssueLeaf("qunerve-broker", sans,
		natspki.WithLeafNotAfter(notAfter),
		natspki.WithEKU(x509.ExtKeyUsageServerAuth),
	)
}

// IssueClientCertificate issues a broker client certificate for one actor,
// expiring at notAfter. It carries clientAuth only, and no SANs at all: it
// authenticates a caller, and a caller has no address.
func (a *Authority) IssueClientCertificate(name string, notAfter time.Time) (certPEM, keyPEM []byte, err error) {
	if err := withinAuthority(a.BrokerCA, notAfter, name+" client certificate"); err != nil {
		return nil, nil, err
	}
	return a.BrokerCA.IssueLeaf(name, nil,
		natspki.WithLeafNotAfter(notAfter),
		natspki.WithEKU(x509.ExtKeyUsageClientAuth),
	)
}

// IssuePeeringCertificate issues a peering identity for one sidecar,
// expiring at notAfter. Identity travels in a URI SAN rather than a DNS name,
// so the certificate names its holder and not a location. It carries both
// clientAuth and serverAuth because a peer dials and listens on the same
// identity.
func (a *Authority) IssuePeeringCertificate(name string, notAfter time.Time) (certPEM, keyPEM []byte, err error) {
	if err := withinAuthority(a.PeeringCA, notAfter, name+" peering certificate"); err != nil {
		return nil, nil, err
	}
	uri := &url.URL{Scheme: "spiffe", Host: spiffeTrustDomain, Path: "/" + name}
	return a.PeeringCA.IssueLeaf(name, nil,
		natspki.WithLeafNotAfter(notAfter),
		natspki.WithEKU(x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth),
		natspki.WithURISAN(uri),
	)
}

// PeeringURI is the identity a peering certificate for name must carry.
// Verification compares the presented URI SAN against this exactly, so a
// certificate issued to one sidecar cannot be presented by another.
func PeeringURI(name string) string {
	return (&url.URL{Scheme: "spiffe", Host: spiffeTrustDomain, Path: "/" + name}).String()
}

// BootstrapNotAfter is the expiry every bootstrap artifact carries: the
// broker CA's own expiry instant, copied rather than recomputed.
//
// Bootstrap has no reissue command — cert reissue replaces the broker
// keypair and badge reissue replaces one badge, and neither touches this — so
// a ninety-day bootstrap credential would make every domain unrecoverable
// after ninety days. Recomputing five years from now instead of copying the
// CA's instant would land microseconds later and leave the credential
// outliving the authority that signed it.
func (a *Authority) BootstrapNotAfter() time.Time { return a.BrokerCA.NotAfter() }

// IssueBootstrapCredential mints the provisioning credential. It expires with
// the CA, carries only topology-management permissions, and is never issued
// as a badge.
func (a *Authority) IssueBootstrapCredential() ([]byte, error) {
	creds, err := a.Trust.IssueUserCreds(
		natsidentity.BootstrapPermissions(),
		natspki.WithUserExpiry(a.BootstrapNotAfter()),
	)
	if err != nil {
		return nil, fmt.Errorf("issue bootstrap credential: %w", err)
	}
	return creds, nil
}

// IssueBootstrapClientCertificate issues the bootstrap identity's client
// certificate, used only when the domain requires client authentication. It
// expires with the CA for the same reason the credential does.
func (a *Authority) IssueBootstrapClientCertificate() (certPEM, keyPEM []byte, err error) {
	return a.IssueClientCertificate("qunerve-bootstrap", a.BootstrapNotAfter())
}

// SignBadge signs a badge payload and returns the finished armoured badge.
//
// Signing lives here because the key does. The badge package produces the
// exact bytes to be signed and assembles the token, but never holds a signing
// key — which is what keeps it importable by project-side code that must be
// able to verify badges and unable to mint them.
func (a *Authority) SignBadge(payload badge.Payload) ([]byte, error) {
	signingInput, err := badge.SigningInput(payload)
	if err != nil {
		return nil, err
	}
	signature := ed25519.Sign(a.BadgeSigningKey, signingInput)
	return badge.Assemble(signingInput, signature)
}

// EncodeSigningKey encodes an Ed25519 private key as PKCS#8 PEM.
func EncodeSigningKey(key ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal badge-signing key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// EncodeVerifier encodes an Ed25519 public key as PKIX PEM.
func EncodeVerifier(key ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, fmt.Errorf("marshal badge verifier: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// DecodeVerifier reads a PKIX PEM Ed25519 public key.
func DecodeVerifier(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("badge verifier: no PEM block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("badge verifier: %w", err)
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("badge verifier: got %T, want ed25519.PublicKey", parsed)
	}
	return key, nil
}

// DecodeSigningKey reads a PKCS#8 PEM Ed25519 private key.
func DecodeSigningKey(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("badge-signing key: no PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("badge-signing key: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("badge-signing key: got %T, want ed25519.PrivateKey", parsed)
	}
	return key, nil
}
