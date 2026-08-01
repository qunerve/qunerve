package callerid_test

import (
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"testing"

	"github.com/qunerve/qunerve/internal/natspki"
)

// testAuthority issues a security domain's identity certificates, and the
// pool that verifies them.
func testAuthority(t *testing.T) (*natspki.CA, *x509.CertPool) {
	t.Helper()
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatal("append CA to pool")
	}
	return ca, pool
}

// testIdentity issues one sidecar's identity certificate, shaped as the
// peering authority issues them: identity in a single URI SAN.
func testIdentity(t *testing.T, ca *natspki.CA, node string) tls.Certificate {
	t.Helper()
	uri := &url.URL{Scheme: "spiffe", Host: "qunerve", Path: "/" + node}
	certPEM, keyPEM, err := ca.IssueLeaf(node, nil,
		natspki.WithURISAN(uri),
		natspki.WithEKU(x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth))
	if err != nil {
		t.Fatalf("IssueLeaf(%s): %v", node, err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return cert
}
