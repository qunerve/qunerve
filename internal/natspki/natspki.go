package natspki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

// defaultLifetime is used when no WithCALifetime/WithLeafLifetime option is
// given — matches this package's original, test/example-oriented behavior.
const defaultLifetime = 24 * time.Hour

// CA is a self-signed certificate authority that can issue leaf certificates.
type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey

	// CertPEM is the CA's own certificate, PEM-encoded.
	CertPEM []byte
}

type caOptions struct {
	lifetime time.Duration
}

// CAOption configures GenerateCA.
type CAOption func(*caOptions)

// WithCALifetime overrides the CA certificate's validity period (default 24h).
func WithCALifetime(d time.Duration) CAOption {
	return func(o *caOptions) { o.lifetime = d }
}

// GenerateCA creates a new self-signed CA.
func GenerateCA(opts ...CAOption) (*CA, error) {
	o := caOptions{lifetime: defaultLifetime}
	for _, opt := range opts {
		opt(&o)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "qunerve-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(o.lifetime),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create CA cert: %w", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA cert: %w", err)
	}
	return &CA{cert: cert, key: key, CertPEM: encodePEM("CERTIFICATE", der)}, nil
}

// KeyPEM returns the CA's private key, PEM-encoded, for persisting an
// authority that must outlive the process that created it. LoadCA reads back
// what this returns. Callers that only need to verify a chain want CertPEM
// instead — this is signing material.
func (ca *CA) KeyPEM() ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(ca.key)
	if err != nil {
		return nil, fmt.Errorf("marshal CA key: %w", err)
	}
	return encodePEM("EC PRIVATE KEY", der), nil
}

// NotAfter is the instant this CA's own certificate expires. Material that
// must not outlive its authority is issued with exactly this value rather
// than a recomputed duration, which would land after it.
func (ca *CA) NotAfter() time.Time { return ca.cert.NotAfter }

// LoadCA reconstructs a CA from its previously generated certificate and
// private key (both PEM-encoded). Use this to issue an additional leaf
// certificate against an existing CA — for example, adding one more
// sidecar's identity later — without regenerating the CA and invalidating
// every certificate it already issued.
func LoadCA(certPEM, keyPEM []byte) (*CA, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, errors.New("load CA: no PEM certificate found")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("load CA: parse certificate: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, errors.New("load CA: no PEM private key found")
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("load CA: parse private key: %w", err)
	}

	return &CA{cert: cert, key: key, CertPEM: certPEM}, nil
}

type leafOptions struct {
	lifetime time.Duration
	notAfter time.Time
	uris     []*url.URL
	eku      []x509.ExtKeyUsage
}

// LeafOption configures (*CA).IssueLeaf.
type LeafOption func(*leafOptions)

// WithLeafLifetime overrides the leaf certificate's validity period (default 24h).
func WithLeafLifetime(d time.Duration) LeafOption {
	return func(o *leafOptions) { o.lifetime = d }
}

// WithLeafNotAfter pins the leaf's expiry to an exact instant, overriding any
// lifetime. Use it when a certificate must not outlive something else by even
// a moment — a bootstrap credential that has to expire with its CA, or a
// certificate inside a badge that has to expire with the badge. Computing the
// same duration from a slightly later "now" would push the leaf past the thing
// it is supposed to expire alongside.
func WithLeafNotAfter(t time.Time) LeafOption {
	return func(o *leafOptions) { o.notAfter = t }
}

// WithURISAN adds a URI Subject Alternative Name to the leaf certificate —
// e.g. a SPIFFE-shaped identity (spiffe://qunerve/<service-name>) that a
// verifier can read after the chain validates, instead of encoding identity
// in the Common Name.
func WithURISAN(u *url.URL) LeafOption {
	return func(o *leafOptions) { o.uris = append(o.uris, u) }
}

// WithEKU replaces the leaf's extended key usages. The default issues both
// serverAuth and clientAuth, which suits a peer that both dials and listens
// but is too wide for a certificate with one role: a client certificate
// issued with serverAuth could be presented as a server. Callers that know
// the role — a broker's server certificate, a client certificate in a badge —
// name it here so verification can insist on it.
func WithEKU(usages ...x509.ExtKeyUsage) LeafOption {
	return func(o *leafOptions) { o.eku = usages }
}

// IssueLeaf issues a certificate signed by ca, valid for the given Subject
// Alternative Names (hostnames or IP literals). Returns the leaf's
// certificate and private key, both PEM-encoded.
func (ca *CA) IssueLeaf(commonName string, sans []string, opts ...LeafOption) (certPEM, keyPEM []byte, err error) {
	o := leafOptions{
		lifetime: defaultLifetime,
		eku:      []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	for _, opt := range opts {
		opt(&o)
	}

	notAfter := o.notAfter
	if notAfter.IsZero() {
		notAfter = time.Now().Add(o.lifetime)
	}
	if !notAfter.After(time.Now()) {
		return nil, nil, fmt.Errorf("issue %s: certificate would already be expired (not after %s)", commonName, notAfter.Format(time.RFC3339))
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate %s key: %w", commonName, err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  o.eku,
		URIs:         o.uris,
	}
	for _, san := range sans {
		if ip := net.ParseIP(san); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, san)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, nil, fmt.Errorf("create %s cert: %w", commonName, err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal %s key: %w", commonName, err)
	}
	return encodePEM("CERTIFICATE", der), encodePEM("EC PRIVATE KEY", keyDER), nil
}

func encodePEM(blockType string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
}

// Trust is a NATS Operator with one JetStream-enabled Account, plus the
// Operator's required system account. It can issue Users within that
// Account.
type Trust struct {
	OperatorJWT string

	AccountJWT       string
	AccountPublicKey string

	SystemAccountJWT       string
	SystemAccountPublicKey string

	operatorKey nkeys.KeyPair
	accountKey  nkeys.KeyPair
}

// AccountSeed returns the account signer's nkey seed. Persisting it is what
// lets a later process issue users into this account: without it a Trust dies
// with the process that generated it, and no credential can ever be minted
// again. Treat it as secret — it is the account's signing key.
func (tr *Trust) AccountSeed() ([]byte, error) {
	seed, err := tr.accountKey.Seed()
	if err != nil {
		return nil, fmt.Errorf("export account seed: %w", err)
	}
	return seed, nil
}

// OperatorSeed returns the operator signer's nkey seed. Nothing in normal
// operation needs it — account and system-account JWTs are signed once, at
// creation — but losing it makes those signatures unreproducible, so it is
// persisted as recovery material rather than discarded.
func (tr *Trust) OperatorSeed() ([]byte, error) {
	seed, err := tr.operatorKey.Seed()
	if err != nil {
		return nil, fmt.Errorf("export operator seed: %w", err)
	}
	return seed, nil
}

// LoadAccountSigner reconstructs only the account-issuing half of a Trust
// from a persisted account seed. It can mint users; it cannot sign account or
// operator JWTs, because it never sees the operator key. That is the whole
// point: issuing a credential should not require loading the key that could
// mint a new account.
func LoadAccountSigner(accountSeed []byte) (*Trust, error) {
	kp, err := nkeys.FromSeed(accountSeed)
	if err != nil {
		return nil, fmt.Errorf("load account seed: %w", err)
	}
	pub, err := kp.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("load account seed: public key: %w", err)
	}
	if !nkeys.IsValidPublicAccountKey(pub) {
		return nil, errors.New("load account seed: not an account key")
	}
	return &Trust{AccountPublicKey: pub, accountKey: kp}, nil
}

// GenerateTrust creates a NATS Operator, its required system account, and
// one JetStream-enabled Account signed by the operator.
func GenerateTrust() (*Trust, error) {
	opKey, err := nkeys.CreateOperator()
	if err != nil {
		return nil, fmt.Errorf("create operator key: %w", err)
	}
	opPub, err := opKey.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("operator public key: %w", err)
	}

	sysKey, err := nkeys.CreateAccount()
	if err != nil {
		return nil, fmt.Errorf("create system account key: %w", err)
	}
	sysPub, err := sysKey.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("system account public key: %w", err)
	}
	sysClaims := jwt.NewAccountClaims(sysPub)
	sysClaims.Name = "qunerve-system"
	sysJWT, err := sysClaims.Encode(opKey)
	if err != nil {
		return nil, fmt.Errorf("encode system account jwt: %w", err)
	}

	opClaims := jwt.NewOperatorClaims(opPub)
	opClaims.Name = "qunerve-operator"
	opClaims.SystemAccount = sysPub
	opJWT, err := opClaims.Encode(opKey)
	if err != nil {
		return nil, fmt.Errorf("encode operator jwt: %w", err)
	}

	accKey, err := nkeys.CreateAccount()
	if err != nil {
		return nil, fmt.Errorf("create account key: %w", err)
	}
	accPub, err := accKey.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("account public key: %w", err)
	}
	accClaims := jwt.NewAccountClaims(accPub)
	accClaims.Name = "qunerve-account"
	accClaims.Limits.JetStreamLimits = jwt.JetStreamLimits{
		MemoryStorage: jwt.NoLimit,
		DiskStorage:   jwt.NoLimit,
		Streams:       jwt.NoLimit,
		Consumer:      jwt.NoLimit,
	}
	accJWT, err := accClaims.Encode(opKey)
	if err != nil {
		return nil, fmt.Errorf("encode account jwt: %w", err)
	}

	return &Trust{
		OperatorJWT:            opJWT,
		AccountJWT:             accJWT,
		AccountPublicKey:       accPub,
		SystemAccountJWT:       sysJWT,
		SystemAccountPublicKey: sysPub,
		operatorKey:            opKey,
		accountKey:             accKey,
	}, nil
}

// UserOption configures (*Trust).IssueUserCreds.
type UserOption func(*jwt.UserClaims)

// WithUserExpiry pins the user JWT's expiry to an exact instant. A credential
// carried inside a badge uses the badge's own expiry so the two cannot
// disagree: a JWT that expired first would leave a badge that still verifies
// but can no longer connect.
func WithUserExpiry(t time.Time) UserOption {
	return func(c *jwt.UserClaims) { c.Expires = t.Unix() }
}

// IssueUserCreds mints a .creds file (User JWT + NKey seed, formatted per
// the standard NATS creds template) for a new user in this Trust's
// account, with the given permissions. Without WithUserExpiry the credential
// does not expire.
func (tr *Trust) IssueUserCreds(perms jwt.Permissions, opts ...UserOption) ([]byte, error) {
	userKey, err := nkeys.CreateUser()
	if err != nil {
		return nil, fmt.Errorf("create user key: %w", err)
	}
	userPub, err := userKey.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("user public key: %w", err)
	}
	userClaims := jwt.NewUserClaims(userPub)
	userClaims.Permissions = perms
	for _, opt := range opts {
		opt(userClaims)
	}
	userJWT, err := userClaims.Encode(tr.accountKey)
	if err != nil {
		return nil, fmt.Errorf("encode user jwt: %w", err)
	}
	seed, err := userKey.Seed()
	if err != nil {
		return nil, fmt.Errorf("user seed: %w", err)
	}
	creds, err := jwt.FormatUserConfig(userJWT, seed)
	if err != nil {
		return nil, fmt.Errorf("format creds: %w", err)
	}
	return creds, nil
}
