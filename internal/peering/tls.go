package peering

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/url"
	"os"
	"strings"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

// TLSFiles are the three file paths mounted for peering mTLS: the peering
// CA (trust anchor, dedicated to peering and separate from the broker's own
// CA) and this sidecar's own certificate/key.
type TLSFiles struct {
	CAFile   string
	CertFile string
	KeyFile  string
}

// serverCredentials builds the peering listener's TLS credentials: requires
// and verifies every dialing peer's client certificate against the peering
// CA. No hostname workaround is needed here — client-certificate
// verification never checks hostnames in either direction. Which specific
// peer identity a connection claims to be is not checked here: the listener
// accepts any domain member, and the Control handler binds the presented
// certificate to the peer's claimed node ID once Hello arrives.
func serverCredentials(cert tls.Certificate, pool *x509.CertPool) credentials.TransportCredentials {
	return credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
}

// clientCredentialsFor builds the peering dialer's TLS credentials for one
// specific dial, bound to expectedPeerName. The presented URI SAN must name
// the resolved peer identity, not merely chain to the issuing CA. Otherwise,
// a stale or tampered registry entry could redirect a call meant for peer B
// to peer C and pass unnoticed because both certificates chain to the same
// peering CA.
//
// Peer identity lives in a URI SAN, not a DNS name matching the dialed
// address, so Go's default hostname verification can never succeed here.
// InsecureSkipVerify only disables that one check; VerifyPeerCertificate
// immediately replaces it with explicit chain and identity verification —
// the standard pattern for SPIFFE-style identity, not a weakened check.
func clientCredentialsFor(cert tls.Certificate, pool *x509.CertPool, expectedPeerName string) credentials.TransportCredentials {
	return credentials.NewTLS(&tls.Config{
		Certificates:          []tls.Certificate{cert},
		InsecureSkipVerify:    true, //nolint:gosec // replaced by VerifyPeerCertificate below, not skipped
		VerifyPeerCertificate: verifyAgainstCAAndIdentity(pool, expectedPeerName),
	})
}

// clientCredentials is clientCredentialsFor's file-loading convenience form,
// used by tests that dial once against freshly written identity files. The
// dialer's own session manager instead loads its certificate and the CA
// once and calls clientCredentialsFor directly per dial, so repeated dials
// to different peers never re-read the same files.
func clientCredentials(files TLSFiles, expectedPeerName string) (credentials.TransportCredentials, error) {
	cert, pool, err := loadCertAndCA(files)
	if err != nil {
		return nil, err
	}
	return clientCredentialsFor(cert, pool, expectedPeerName), nil
}

func loadCertAndCA(files TLSFiles) (tls.Certificate, *x509.CertPool, error) {
	cert, err := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("peering: load cert/key: %w", err)
	}
	caPEM, err := os.ReadFile(files.CAFile)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("peering: read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return tls.Certificate{}, nil, fmt.Errorf("peering: parse CA file %s", files.CAFile)
	}
	return cert, pool, nil
}

// verifyAgainstCAAndIdentity replaces hostname-based verification with
// chain verification against pool, then confirms the verified leaf's URI
// SAN names exactly expectedPeerName. Both checks matter: the chain proves
// domain membership, the identity check proves it is membership by the
// specific peer this dial is for.
func verifyAgainstCAAndIdentity(pool *x509.CertPool, expectedPeerName string) func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		leaf, err := verifyChain(rawCerts, pool)
		if err != nil {
			return err
		}
		return requirePeeringURI(leaf, expectedPeerName)
	}
}

// verifyChain parses the presented certificate chain and verifies it
// against pool, returning the verified leaf. Authorization — which
// identity the verified chain belongs to — is the caller's job.
func verifyChain(rawCerts [][]byte, pool *x509.CertPool) (*x509.Certificate, error) {
	if len(rawCerts) == 0 {
		return nil, fmt.Errorf("peering: no certificate presented")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return nil, fmt.Errorf("peering: parse presented certificate: %w", err)
	}
	intermediates := x509.NewCertPool()
	for _, raw := range rawCerts[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, fmt.Errorf("peering: parse presented certificate: %w", err)
		}
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         pool,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return nil, fmt.Errorf("peering: verify peer certificate: %w", err)
	}
	return leaf, nil
}

// peeringURI is the identity a peering certificate must carry for name. It
// mirrors internal/auth/identity.PeeringURI and
// internal/auth/badge's own unexported copy of the same — this package
// has no reason to import either just for a string format.
func peeringURI(name string) string {
	return (&url.URL{Scheme: "spiffe", Host: "qunerve", Path: "/" + name}).String()
}

// requirePeeringURI insists leaf carries exactly one URI SAN, and that it
// is peeringURI(expectedName) — not merely one of several. A containment
// check would accept a certificate naming both "api" and "worker" as
// either one; requiring exactly one closes that. Used on both sides of a
// peering connection: the dialer checks the peer it just verified is who
// it meant to reach, and the listener checks an inbound Hello's claimed
// node ID against the certificate that was actually presented for it.
func requirePeeringURI(leaf *x509.Certificate, expectedName string) error {
	want := peeringURI(expectedName)
	if len(leaf.URIs) != 1 {
		return fmt.Errorf("peering: certificate carries %d URI SAN(s), want exactly one (%s)", len(leaf.URIs), want)
	}
	if got := leaf.URIs[0].String(); got != want {
		return fmt.Errorf("peering: certificate identifies %q, want %q", got, want)
	}
	return nil
}

// verifyHelloIdentity binds an inbound control channel's claimed node ID to
// the certificate actually presented for it. A plaintext connection has no
// certificate to check — ctx carries no credentials.TLSInfo — and is
// accepted as today's trusted-networks-only posture already does; the
// listener's own mTLS requirement, not this function, is what closes that
// path when peering.tls is configured.
func verifyHelloIdentity(ctx context.Context, claimedNodeID string) error {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return nil
	}
	if len(tlsInfo.State.PeerCertificates) == 0 {
		return fmt.Errorf("peering: no certificate presented")
	}
	return requirePeeringURI(tlsInfo.State.PeerCertificates[0], claimedNodeID)
}

// peerNodeID reports the identity in the certificate presented on this RPC's
// own connection, or the empty string when the connection carries none.
//
// It reads the certificate of the call in hand rather than consulting the
// session manager. An inbound Invoke is not associated with a control
// session — a peer may open an authenticated connection and invoke without
// ever establishing one — so a session-keyed lookup would answer about an
// unrelated connection, or about no connection at all.
//
// A plaintext connection yields the empty string rather than an error: the
// listener's own mutual-TLS requirement, not this function, is what closes
// that path when peering identities are configured.
func peerNodeID(ctx context.Context) (string, error) {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", nil
	}
	tlsInfo, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return "", nil
	}
	if len(tlsInfo.State.PeerCertificates) == 0 {
		return "", fmt.Errorf("peering: no certificate presented")
	}
	leaf := tlsInfo.State.PeerCertificates[0]
	if len(leaf.URIs) != 1 {
		return "", fmt.Errorf("peering: certificate carries %d URI SAN(s), want exactly one", len(leaf.URIs))
	}
	uri := leaf.URIs[0]
	// Derived from the path, then checked by rebuilding the whole identity:
	// the name is only accepted if it reproduces the URI the certificate
	// actually carries, so no other scheme or trust domain can be read as a
	// peering identity.
	name := strings.TrimPrefix(uri.Path, "/")
	if name == "" || uri.String() != peeringURI(name) {
		return "", fmt.Errorf("peering: certificate identity %q is not a peering identity", uri.String())
	}
	return name, nil
}
