package natspki

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"net/url"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
)

func TestLoadCARoundTrip(t *testing.T) {
	ca, err := GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	// Simulate a later process loading the same CA back from disk.
	loaded, err := LoadCA(ca.CertPEM, mustExportKey(t, ca))
	if err != nil {
		t.Fatalf("LoadCA: %v", err)
	}

	certPEM, _, err := loaded.IssueLeaf("service-b", nil)
	if err != nil {
		t.Fatalf("IssueLeaf after LoadCA: %v", err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatal("failed to parse original CA cert into pool")
	}
	leaf := parseCertPEM(t, certPEM)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("leaf issued by loaded CA does not verify against original CA cert: %v", err)
	}
}

func TestIssueLeafURISAN(t *testing.T) {
	ca, err := GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	want, err := url.Parse("spiffe://qunerve/order-service")
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := ca.IssueLeaf("order-service", nil, WithURISAN(want))
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}
	leaf := parseCertPEM(t, certPEM)
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != want.String() {
		t.Fatalf("URIs = %v, want [%s]", leaf.URIs, want)
	}
}

func TestLifetimeOptions(t *testing.T) {
	ca, err := GenerateCA(WithCALifetime(5 * 365 * 24 * time.Hour))
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	if until := time.Until(ca.cert.NotAfter); until < 4*365*24*time.Hour {
		t.Errorf("CA lifetime too short: expires in %v", until)
	}

	certPEM, _, err := ca.IssueLeaf("svc", nil, WithLeafLifetime(90*24*time.Hour))
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}
	leaf := parseCertPEM(t, certPEM)
	if until := time.Until(leaf.NotAfter); until < 89*24*time.Hour || until > 91*24*time.Hour {
		t.Errorf("leaf lifetime = %v, want ~90 days", until)
	}
}

func parseCertPEM(t *testing.T, certPEM []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("no PEM block in certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

// mustExportKey re-derives the CA's private key PEM for LoadCA round-trip
// testing. GenerateCA doesn't export the key (callers aren't meant to need
// it back), so the test regenerates it via the same code path LoadCA uses
// by round-tripping through a throwaway CA created with a known key — here
// we just re-marshal ca's own key since the test lives in-package.
func mustExportKey(t *testing.T, ca *CA) []byte {
	t.Helper()
	keyDER, err := x509.MarshalECPrivateKey(ca.key)
	if err != nil {
		t.Fatalf("marshal CA key: %v", err)
	}
	return encodePEM("EC PRIVATE KEY", keyDER)
}

// A Trust that cannot be persisted dies with the process that generated it,
// leaving a domain unable to mint another credential — the gap that made
// badge issuance after `security new` impossible.
func TestAccountSeedRoundTripIssuesUsers(t *testing.T) {
	trust, err := GenerateTrust()
	if err != nil {
		t.Fatalf("GenerateTrust: %v", err)
	}
	seed, err := trust.AccountSeed()
	if err != nil {
		t.Fatalf("AccountSeed: %v", err)
	}

	// Simulate a later process: only the seed survived.
	signer, err := LoadAccountSigner(seed)
	if err != nil {
		t.Fatalf("LoadAccountSigner: %v", err)
	}
	if signer.AccountPublicKey != trust.AccountPublicKey {
		t.Errorf("reloaded account = %s, want %s", signer.AccountPublicKey, trust.AccountPublicKey)
	}
	if _, err := signer.IssueUserCreds(jwt.Permissions{}); err != nil {
		t.Fatalf("IssueUserCreds after reload: %v", err)
	}
}

func TestOperatorSeedIsRecoverable(t *testing.T) {
	trust, err := GenerateTrust()
	if err != nil {
		t.Fatalf("GenerateTrust: %v", err)
	}
	seed, err := trust.OperatorSeed()
	if err != nil {
		t.Fatalf("OperatorSeed: %v", err)
	}
	if !bytes.HasPrefix(seed, []byte("SO")) {
		t.Errorf("operator seed does not look like one: %q", seed[:2])
	}
}

// An account signer holds the key that mints users. It must not also be able
// to sign a new account, which would need the operator key.
func TestLoadAccountSignerRejectsNonAccountSeed(t *testing.T) {
	trust, err := GenerateTrust()
	if err != nil {
		t.Fatalf("GenerateTrust: %v", err)
	}
	operatorSeed, err := trust.OperatorSeed()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadAccountSigner(operatorSeed); err == nil {
		t.Fatal("LoadAccountSigner accepted an operator seed")
	}
}

func TestWithUserExpiryPinsTheExactInstant(t *testing.T) {
	trust, err := GenerateTrust()
	if err != nil {
		t.Fatalf("GenerateTrust: %v", err)
	}
	expiry := time.Now().Add(90 * 24 * time.Hour).Truncate(time.Second)

	creds, err := trust.IssueUserCreds(jwt.Permissions{}, WithUserExpiry(expiry))
	if err != nil {
		t.Fatalf("IssueUserCreds: %v", err)
	}
	token, err := jwt.ParseDecoratedJWT(creds)
	if err != nil {
		t.Fatalf("ParseDecoratedJWT: %v", err)
	}
	claims, err := jwt.DecodeUserClaims(token)
	if err != nil {
		t.Fatalf("DecodeUserClaims: %v", err)
	}
	if claims.Expires != expiry.Unix() {
		t.Errorf("Expires = %d, want %d", claims.Expires, expiry.Unix())
	}
}

// The default is deliberately both usages, for a peer that dials and listens.
// A certificate with one role names it, so verification can insist on it.
func TestWithEKUNarrowsTheDefault(t *testing.T) {
	ca, err := GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	defaultPEM, _, err := ca.IssueLeaf("both", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := parseCertPEM(t, defaultPEM).ExtKeyUsage; len(got) != 2 {
		t.Errorf("default ExtKeyUsage = %v, want serverAuth and clientAuth", got)
	}

	narrowPEM, _, err := ca.IssueLeaf("client", nil, WithEKU(x509.ExtKeyUsageClientAuth))
	if err != nil {
		t.Fatal(err)
	}
	got := parseCertPEM(t, narrowPEM).ExtKeyUsage
	if len(got) != 1 || got[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("ExtKeyUsage = %v, want [clientAuth] only", got)
	}
}

func TestWithLeafNotAfterRefusesAnAlreadyExpiredInstant(t *testing.T) {
	ca, err := GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	if _, _, err := ca.IssueLeaf("stale", nil, WithLeafNotAfter(time.Now().Add(-time.Minute))); err == nil {
		t.Fatal("issued a certificate that was already expired")
	}
}
