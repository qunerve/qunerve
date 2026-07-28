package natstest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/natsnames"
	"github.com/qunerve/qunerve/internal/natspki"
)

// TLSFixture is a throwaway CA plus one server certificate and one client
// certificate, generated in-process (crypto/x509 — no openssl/nsc binary).
type TLSFixture struct {
	CAFile         string
	ServerCertFile string
	ServerKeyFile  string
	ClientCertFile string
	ClientKeyFile  string
}

// GenerateTLSFixture creates a self-signed CA and issues one server
// certificate (valid for "localhost"/127.0.0.1) and one client certificate
// from it. Call it twice to get an independent second CA — e.g. for an
// "untrusted server certificate" negative test.
func GenerateTLSFixture(t *testing.T) TLSFixture {
	t.Helper()
	dir := t.TempDir()

	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("natstest: %v", err)
	}
	caFile := writeFile(t, dir, "ca.pem", ca.CertPEM)

	serverCertPEM, serverKeyPEM, err := ca.IssueLeaf("qunerve-test-server", []string{"localhost", "127.0.0.1"})
	if err != nil {
		t.Fatalf("natstest: %v", err)
	}
	clientCertPEM, clientKeyPEM, err := ca.IssueLeaf("qunerve-test-client", nil)
	if err != nil {
		t.Fatalf("natstest: %v", err)
	}

	return TLSFixture{
		CAFile:         caFile,
		ServerCertFile: writeFile(t, dir, "server-cert.pem", serverCertPEM),
		ServerKeyFile:  writeFile(t, dir, "server-key.pem", serverKeyPEM),
		ClientCertFile: writeFile(t, dir, "client-cert.pem", clientCertPEM),
		ClientKeyFile:  writeFile(t, dir, "client-key.pem", clientKeyPEM),
	}
}

func writeFile(t *testing.T, dir, filename string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, filename)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("natstest: write %s: %v", path, err)
	}
	return path
}

// JWTFixture is a throwaway NATS Operator with one JetStream-enabled Account
// registered in an in-memory account resolver.
type JWTFixture struct {
	TrustedOperators []*jwt.OperatorClaims
	Resolver         server.AccountResolver
	// SystemAccount is the operator's required system account public key
	// (JetStream in operator/JWT mode refuses to start without one).
	SystemAccount string

	trust *natspki.Trust
}

// GenerateJWTFixture creates a NATS Operator, its required system account,
// and one JetStream-enabled Account — all signed by the operator and stored
// in an in-memory resolver.
func GenerateJWTFixture(t *testing.T) *JWTFixture {
	t.Helper()

	trust, err := natspki.GenerateTrust()
	if err != nil {
		t.Fatalf("natstest: %v", err)
	}

	decodedOp, err := jwt.DecodeOperatorClaims(trust.OperatorJWT)
	if err != nil {
		t.Fatalf("natstest: decode operator jwt: %v", err)
	}

	resolver := &server.MemAccResolver{}
	if err := resolver.Store(trust.SystemAccountPublicKey, trust.SystemAccountJWT); err != nil {
		t.Fatalf("natstest: store system account jwt: %v", err)
	}
	if err := resolver.Store(trust.AccountPublicKey, trust.AccountJWT); err != nil {
		t.Fatalf("natstest: store account jwt: %v", err)
	}

	return &JWTFixture{
		TrustedOperators: []*jwt.OperatorClaims{decodedOp},
		Resolver:         resolver,
		SystemAccount:    trust.SystemAccountPublicKey,
		trust:            trust,
	}
}

// IssueUserCreds mints a .creds file for a new user in the fixture's
// account with the given permissions, and returns its file path. Pass a
// zero jwt.Permissions for a user with no allowed subjects (used to test
// permission denial) — these are test fixtures only, not a real
// least-privilege profile.
func (jf *JWTFixture) IssueUserCreds(t *testing.T, perms jwt.Permissions) string {
	t.Helper()

	creds, err := jf.trust.IssueUserCreds(perms)
	if err != nil {
		t.Fatalf("natstest: %v", err)
	}

	path := filepath.Join(t.TempDir(), "user.creds")
	if err := os.WriteFile(path, creds, 0o600); err != nil {
		t.Fatalf("natstest: write creds: %v", err)
	}
	return path
}

// SecureOptions configures StartSecure.
type SecureOptions struct {
	TLS TLSFixture
	JWT *JWTFixture
	// RequireClientAuth enables mTLS: the server requires and verifies a
	// client certificate signed by TLS's CA.
	RequireClientAuth bool
}

// StartSecure runs a JetStream-enabled, TLS(+mTLS)-protected, JWT-authenticated
// embedded server for security tests, and returns its tls:// client URL.
func StartSecure(t *testing.T, opts SecureOptions) (url string, shutdown func()) {
	t.Helper()

	cert, err := tls.LoadX509KeyPair(opts.TLS.ServerCertFile, opts.TLS.ServerKeyFile)
	if err != nil {
		t.Fatalf("natstest: load server keypair: %v", err)
	}
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{cert}}

	so := &server.Options{
		Host:             "127.0.0.1",
		Port:             -1, // random available port
		JetStream:        true,
		StoreDir:         t.TempDir(),
		TLSConfig:        tlsConfig,
		TrustedOperators: opts.JWT.TrustedOperators,
		AccountResolver:  opts.JWT.Resolver,
		SystemAccount:    opts.JWT.SystemAccount,
	}
	if opts.RequireClientAuth {
		caPEM, err := os.ReadFile(opts.TLS.CAFile)
		if err != nil {
			t.Fatalf("natstest: read CA file: %v", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			t.Fatalf("natstest: parse CA file %s", opts.TLS.CAFile)
		}
		tlsConfig.ClientCAs = pool
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		so.TLSVerify = true
	}

	srv, err := server.NewServer(so)
	if err != nil {
		t.Fatalf("natstest: create secure server: %v", err)
	}
	srv.Start()

	var once sync.Once
	shutdown = func() { once.Do(srv.Shutdown) }
	t.Cleanup(shutdown)

	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("natstest: secure server never became ready")
	}
	return srv.ClientURL(), shutdown
}

// ProvisionCoreResourcesSecure provisions the QUNERVE_EVENTS stream and
// the qunerve-state/qunerve-routes buckets on a StartSecure server, using
// credsFile (an unrestricted credential, e.g. issued via
// jwtFix.IssueUserCreds(t, allowAll())) and caFile for the TLS-secured
// connection this provisioning step itself needs. Tests built on
// StartSecure — unlike Start/StartStoppable — do not get these resources
// for free, since a JWT/operator-trust server has no single
// always-available no-auth connection to provision through; call this
// once, after issuing creds, before any internal/adapter/natsadapter.Connect
// call that expects them to already exist. When the server was started
// with RequireClientAuth, pass the fixture's client cert/key pair as
// clientCert/clientKey — omit both (empty strings) otherwise.
func ProvisionCoreResourcesSecure(t *testing.T, url, caFile, credsFile string, clientCert, clientKey string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	dialOpts := []nats.Option{nats.UserCredentials(credsFile), nats.RootCAs(caFile)}
	if clientCert != "" {
		dialOpts = append(dialOpts, nats.ClientCert(clientCert, clientKey))
	}
	nc, err := nats.Connect(url, dialOpts...)
	if err != nil {
		t.Fatalf("natstest: provisioning connect: %v", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("natstest: jetstream: %v", err)
	}
	if _, err := js.CreateOrUpdateStream(ctx, jetstream.StreamConfig{
		Name:     natsnames.EventStreamName,
		Subjects: []string{natsnames.EventStreamFilter},
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatalf("natstest: provision %s stream: %v", natsnames.EventStreamName, err)
	}
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   natsnames.StateBucketName,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatalf("natstest: provision %s bucket: %v", natsnames.StateBucketName, err)
	}
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   natsnames.RoutesBucketName,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatalf("natstest: provision %s bucket: %v", natsnames.RoutesBucketName, err)
	}
}
