package peering

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/peer"

	peeringv1 "github.com/qunerve/qunerve/api/peering/v1"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/natspki"
)

type stubDispatcher struct{}

func (stubDispatcher) DispatchLocal(_ context.Context, _, _ string, _ []byte, _ map[string]string, _ *engine.PeerCall) ([]byte, map[string]string, error) {
	return []byte("ok"), nil, nil
}

// writeIdentity issues a leaf certificate (with a SPIFFE-shaped URI SAN)
// from ca and writes it, alongside the CA's own certificate, to files
// under t.TempDir(), returning the TLSFiles a real deployment would mount.
func writeIdentity(t *testing.T, ca *natspki.CA, name string) TLSFiles {
	t.Helper()
	dir := t.TempDir()

	uri, err := url.Parse("spiffe://qunerve/" + name)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.IssueLeaf(name, nil, natspki.WithURISAN(uri))
	if err != nil {
		t.Fatalf("issue leaf for %s: %v", name, err)
	}

	caFile := filepath.Join(dir, "ca.pem")
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	for path, data := range map[string][]byte{caFile: ca.CertPEM, certFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	return TLSFiles{CAFile: caFile, CertFile: certFile, KeyFile: keyFile}
}

// startTLSServer builds a real peering server requiring mTLS and serves it
// on a random loopback port. Returns the address and a stop function.
func startTLSServer(t *testing.T, files TLSFiles) string {
	t.Helper()
	cert, pool, err := loadCertAndCA(files)
	if err != nil {
		t.Fatalf("loadCertAndCA: %v", err)
	}
	creds := serverCredentials(cert, pool)
	srv := newServer(stubDispatcher{}, newSessionManager("server-node", newRouteTable(slog.Default()), nil, slog.Default()), Limits{}, creds, slog.Default())

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go srv.serve(lis) //nolint:errcheck // test server, stopped via t.Cleanup
	t.Cleanup(func() { srv.grpcServer.Stop() })
	return lis.Addr().String()
}

func TestPeeringMTLSRejectsPlaintextDial(t *testing.T) {
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	serverFiles := writeIdentity(t, ca, "server-node")
	addr := startTLSServer(t, serverFiles)

	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client := peeringv1.NewQunervePeeringClient(conn)
	if _, err := client.Invoke(ctx, &peeringv1.PeerInvokeRequest{ServiceName: "x", Method: "y"}); err == nil {
		t.Fatal("Invoke succeeded over a plaintext dial against an mTLS-required server, want error")
	}
}

func TestPeeringMTLSRejectsUntrustedCA(t *testing.T) {
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	serverFiles := writeIdentity(t, ca, "server-node")
	addr := startTLSServer(t, serverFiles)

	wrongCA, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	clientFiles := writeIdentity(t, wrongCA, "client-node")

	creds, err := clientCredentials(clientFiles, "server-node")
	if err != nil {
		t.Fatalf("clientCredentials: %v", err)
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client := peeringv1.NewQunervePeeringClient(conn)
	if _, err := client.Invoke(ctx, &peeringv1.PeerInvokeRequest{ServiceName: "x", Method: "y"}); err == nil {
		t.Fatal("Invoke succeeded with a client cert from an untrusted CA, want error")
	}
}

// A certificate that chains to the peering CA but was issued to a different
// peer must be rejected when dialing a specific, named peer. The CA alone
// proves domain membership, not that this is the intended peer.
func TestPeeringMTLSDialerRejectsWrongPeerIdentity(t *testing.T) {
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	// The server actually presents "impostor-node"'s certificate — signed
	// by the real CA, structurally valid — while the dialer expects to
	// reach "server-node".
	serverFiles := writeIdentity(t, ca, "impostor-node")
	addr := startTLSServer(t, serverFiles)

	clientFiles := writeIdentity(t, ca, "client-node")
	creds, err := clientCredentials(clientFiles, "server-node")
	if err != nil {
		t.Fatalf("clientCredentials: %v", err)
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client := peeringv1.NewQunervePeeringClient(conn)
	if _, err := client.Invoke(ctx, &peeringv1.PeerInvokeRequest{ServiceName: "x", Method: "y"}); err == nil {
		t.Fatal("Invoke succeeded against a domain-valid certificate issued to a different peer than the one dialed, want error")
	}
}

// A certificate naming more than one identity must be accepted for none of
// them: a containment check ("does the SAN list include the expected
// name?") would accept this cert for both "api" and "worker", which is
// exactly the ambiguity requiring exactly one URI SAN closes.
func TestPeeringMTLSDialerRejectsCertificateWithMultipleIdentities(t *testing.T) {
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	serverFiles := writeMultiIdentity(t, ca, "api", "worker")
	addr := startTLSServer(t, serverFiles)

	clientFiles := writeIdentity(t, ca, "client-node")
	for _, expected := range []string{"api", "worker"} {
		t.Run("expecting "+expected, func(t *testing.T) {
			creds, err := clientCredentials(clientFiles, expected)
			if err != nil {
				t.Fatalf("clientCredentials: %v", err)
			}
			conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			defer conn.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			client := peeringv1.NewQunervePeeringClient(conn)
			if _, err := client.Invoke(ctx, &peeringv1.PeerInvokeRequest{ServiceName: "x", Method: "y"}); err == nil {
				t.Fatalf("Invoke succeeded against a certificate naming both api and worker, dialed expecting %q", expected)
			}
		})
	}
}

// writeMultiIdentity issues a leaf certificate carrying one URI SAN per
// name in names, writing it and ca's own certificate to files under
// t.TempDir().
func writeMultiIdentity(t *testing.T, ca *natspki.CA, names ...string) TLSFiles {
	t.Helper()
	dir := t.TempDir()

	var opts []natspki.LeafOption
	for _, name := range names {
		uri, err := url.Parse("spiffe://qunerve/" + name)
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, natspki.WithURISAN(uri))
	}
	certPEM, keyPEM, err := ca.IssueLeaf(names[0], nil, opts...)
	if err != nil {
		t.Fatalf("issue leaf for %v: %v", names, err)
	}

	caFile := filepath.Join(dir, "ca.pem")
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	for path, data := range map[string][]byte{caFile: ca.CertPEM, certFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	return TLSFiles{CAFile: caFile, CertFile: certFile, KeyFile: keyFile}
}

// An inbound connection's Hello.NodeId is a self-reported claim, not proof.
// verifyHelloIdentity binds it to the certificate the peering CA actually
// verified for this connection.
func TestVerifyHelloIdentity(t *testing.T) {
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	realCert := issueLeaf(t, ca, "real-node")

	t.Run("plaintext connection is not checked", func(t *testing.T) {
		ctx := peer.NewContext(context.Background(), &peer.Peer{AuthInfo: nil})
		if err := verifyHelloIdentity(ctx, "anything"); err != nil {
			t.Errorf("plaintext connection was rejected: %v", err)
		}
	})

	t.Run("matching claim is accepted", func(t *testing.T) {
		ctx := peer.NewContext(context.Background(), &peer.Peer{
			AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{realCert}}},
		})
		if err := verifyHelloIdentity(ctx, "real-node"); err != nil {
			t.Errorf("a Hello claim matching the presented certificate was rejected: %v", err)
		}
	})

	t.Run("a claim naming someone else is rejected", func(t *testing.T) {
		ctx := peer.NewContext(context.Background(), &peer.Peer{
			AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{realCert}}},
		})
		if err := verifyHelloIdentity(ctx, "someone-else"); err == nil {
			t.Fatal("a Hello claiming a node ID the presented certificate does not carry was accepted")
		}
	})

	// A certificate naming both "api" and "worker" must not be usable to
	// claim either identity — the same exactly-one-SAN requirement the
	// dialer side enforces.
	t.Run("a certificate naming multiple identities is rejected for either", func(t *testing.T) {
		multiCert := issueMultiLeaf(t, ca, "api", "worker")
		ctx := peer.NewContext(context.Background(), &peer.Peer{
			AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{multiCert}}},
		})
		for _, claim := range []string{"api", "worker"} {
			if err := verifyHelloIdentity(ctx, claim); err == nil {
				t.Errorf("a Hello claiming %q was accepted against a certificate naming both api and worker", claim)
			}
		}
	})
}

// issueMultiLeaf mints and parses a certificate carrying one URI SAN per
// name in names.
func issueMultiLeaf(t *testing.T, ca *natspki.CA, names ...string) *x509.Certificate {
	t.Helper()
	var opts []natspki.LeafOption
	for _, name := range names {
		uri, err := url.Parse("spiffe://qunerve/" + name)
		if err != nil {
			t.Fatal(err)
		}
		opts = append(opts, natspki.WithURISAN(uri))
	}
	certPEM, _, err := ca.IssueLeaf(names[0], nil, opts...)
	if err != nil {
		t.Fatalf("issue leaf for %v: %v", names, err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("issued certificate is not valid PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse issued certificate: %v", err)
	}
	return cert
}

// issueLeaf mints and parses a certificate for name, without writing it to
// disk — for tests that only need the *x509.Certificate value.
func issueLeaf(t *testing.T, ca *natspki.CA, name string) *x509.Certificate {
	t.Helper()
	uri, err := url.Parse("spiffe://qunerve/" + name)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := ca.IssueLeaf(name, nil, natspki.WithURISAN(uri))
	if err != nil {
		t.Fatalf("issue leaf for %s: %v", name, err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("issued certificate is not valid PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse issued certificate: %v", err)
	}
	return cert
}

func TestPeeringMTLSAcceptsValidPeer(t *testing.T) {
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	serverFiles := writeIdentity(t, ca, "server-node")
	addr := startTLSServer(t, serverFiles)

	clientFiles := writeIdentity(t, ca, "client-node")
	creds, err := clientCredentials(clientFiles, "server-node")
	if err != nil {
		t.Fatalf("clientCredentials: %v", err)
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	client := peeringv1.NewQunervePeeringClient(conn)
	resp, err := client.Invoke(ctx, &peeringv1.PeerInvokeRequest{ServiceName: "x", Method: "y"})
	if err != nil {
		t.Fatalf("Invoke over valid mTLS: %v", err)
	}
	if string(resp.Payload) != "ok" {
		t.Errorf("payload = %q, want ok", resp.Payload)
	}
}
