package natsadapter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"

	"github.com/qunerve/qunerve/test/natstest"
)

// allowAll grants unrestricted pub/sub — a test fixture, not a real
// least-privilege profile.
func allowAll() jwt.Permissions {
	return jwt.Permissions{
		Pub: jwt.Permission{Allow: jwt.StringList{">"}},
		Sub: jwt.Permission{Allow: jwt.StringList{">"}},
	}
}

// denyAll denies everything explicitly — absent Allow/Deny entries mean
// "unrestricted" in NATS, so a real deny-all needs an explicit Deny.
func denyAll() jwt.Permissions {
	return jwt.Permissions{
		Pub: jwt.Permission{Deny: jwt.StringList{">"}},
		Sub: jwt.Permission{Deny: jwt.StringList{">"}},
	}
}

func TestConnectSecureTLS(t *testing.T) {
	tlsFix := natstest.GenerateTLSFixture(t)
	jwtFix := natstest.GenerateJWTFixture(t)
	url, _ := natstest.StartSecure(t, natstest.SecureOptions{TLS: tlsFix, JWT: jwtFix})
	creds := jwtFix.IssueUserCreds(t, allowAll())
	natstest.ProvisionCoreResourcesSecure(t, url, tlsFix.CAFile, creds, "", "")

	c := NewNatsAdapter(Options{
		CredentialsFile: creds,
		ServerCAFile:    tlsFix.CAFile,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx, url); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	c.Close()
}

func TestConnectRejectsUntrustedServerCA(t *testing.T) {
	tlsFix := natstest.GenerateTLSFixture(t)
	wrongCA := natstest.GenerateTLSFixture(t) // independent CA — never trusted by the server
	jwtFix := natstest.GenerateJWTFixture(t)
	url, _ := natstest.StartSecure(t, natstest.SecureOptions{TLS: tlsFix, JWT: jwtFix})
	creds := jwtFix.IssueUserCreds(t, allowAll())

	c := NewNatsAdapter(Options{
		CredentialsFile: creds,
		ServerCAFile:    wrongCA.CAFile,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx, url); err == nil {
		t.Fatal("Connect succeeded with an untrusted server CA, want error")
	}
}

func TestConnectFailsWithMissingCreds(t *testing.T) {
	tlsFix := natstest.GenerateTLSFixture(t)
	jwtFix := natstest.GenerateJWTFixture(t)
	url, _ := natstest.StartSecure(t, natstest.SecureOptions{TLS: tlsFix, JWT: jwtFix})

	c := NewNatsAdapter(Options{
		CredentialsFile: filepath.Join(t.TempDir(), "missing.creds"),
		ServerCAFile:    tlsFix.CAFile,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx, url); err == nil {
		t.Fatal("Connect succeeded with a missing .creds file, want error")
	}
}

func TestConnectMTLS(t *testing.T) {
	tlsFix := natstest.GenerateTLSFixture(t)
	jwtFix := natstest.GenerateJWTFixture(t)
	url, _ := natstest.StartSecure(t, natstest.SecureOptions{TLS: tlsFix, JWT: jwtFix, RequireClientAuth: true})
	creds := jwtFix.IssueUserCreds(t, allowAll())
	natstest.ProvisionCoreResourcesSecure(t, url, tlsFix.CAFile, creds, tlsFix.ClientCertFile, tlsFix.ClientKeyFile)

	t.Run("fails without client cert", func(t *testing.T) {
		c := NewNatsAdapter(Options{
			CredentialsFile: creds,
			ServerCAFile:    tlsFix.CAFile,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.Connect(ctx, url); err == nil {
			t.Fatal("Connect succeeded without a client cert against an mTLS server, want error")
		}
	})

	t.Run("succeeds with client cert", func(t *testing.T) {
		c := NewNatsAdapter(Options{
			CredentialsFile:   creds,
			ServerCAFile:      tlsFix.CAFile,
			RequireClientAuth: true,
			ClientCertFile:    tlsFix.ClientCertFile,
			ClientKeyFile:     tlsFix.ClientKeyFile,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.Connect(ctx, url); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		c.Close()
	})
}

// TestConnectFailsWhenProvisioningDenied covers a second readiness tier
// beyond authentication: a connection can authenticate successfully and
// still fail because its required startup provisioning (stream/KV-bucket
// creation) is denied by its NATS user's permissions.
// The in-memory counterparts of Options' fields: a badge resolves
// credentials and certificates into memory, so this is the path
// project.RuntimeConfig-driven connections actually use, not the file
// paths above.

func mustLoadCAPool(t *testing.T, caFile string) *x509.CertPool {
	t.Helper()
	pem, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatalf("parse CA file %s", caFile)
	}
	return pool
}

func TestConnectSecureTLSInMemory(t *testing.T) {
	tlsFix := natstest.GenerateTLSFixture(t)
	jwtFix := natstest.GenerateJWTFixture(t)
	url, _ := natstest.StartSecure(t, natstest.SecureOptions{TLS: tlsFix, JWT: jwtFix})
	credsFile := jwtFix.IssueUserCreds(t, allowAll())
	natstest.ProvisionCoreResourcesSecure(t, url, tlsFix.CAFile, credsFile, "", "")
	credsBytes, err := os.ReadFile(credsFile)
	if err != nil {
		t.Fatal(err)
	}

	c := NewNatsAdapter(Options{
		CredentialsBytes: credsBytes,
		ServerCA:         mustLoadCAPool(t, tlsFix.CAFile),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx, url); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	c.Close()
}

func TestConnectRejectsUntrustedServerCAInMemory(t *testing.T) {
	tlsFix := natstest.GenerateTLSFixture(t)
	wrongCA := natstest.GenerateTLSFixture(t)
	jwtFix := natstest.GenerateJWTFixture(t)
	url, _ := natstest.StartSecure(t, natstest.SecureOptions{TLS: tlsFix, JWT: jwtFix})
	credsFile := jwtFix.IssueUserCreds(t, allowAll())
	credsBytes, err := os.ReadFile(credsFile)
	if err != nil {
		t.Fatal(err)
	}

	c := NewNatsAdapter(Options{
		CredentialsBytes: credsBytes,
		ServerCA:         mustLoadCAPool(t, wrongCA.CAFile),
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx, url); err == nil {
		t.Fatal("Connect succeeded with an untrusted in-memory server CA, want error")
	}
}

func TestConnectMTLSInMemory(t *testing.T) {
	tlsFix := natstest.GenerateTLSFixture(t)
	jwtFix := natstest.GenerateJWTFixture(t)
	url, _ := natstest.StartSecure(t, natstest.SecureOptions{TLS: tlsFix, JWT: jwtFix, RequireClientAuth: true})
	credsFile := jwtFix.IssueUserCreds(t, allowAll())
	natstest.ProvisionCoreResourcesSecure(t, url, tlsFix.CAFile, credsFile, tlsFix.ClientCertFile, tlsFix.ClientKeyFile)
	credsBytes, err := os.ReadFile(credsFile)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("fails without client cert", func(t *testing.T) {
		c := NewNatsAdapter(Options{
			CredentialsBytes: credsBytes,
			ServerCA:         mustLoadCAPool(t, tlsFix.CAFile),
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.Connect(ctx, url); err == nil {
			t.Fatal("Connect succeeded without a client cert against an mTLS server, want error")
		}
	})

	t.Run("succeeds with client cert", func(t *testing.T) {
		cert, err := tls.LoadX509KeyPair(tlsFix.ClientCertFile, tlsFix.ClientKeyFile)
		if err != nil {
			t.Fatal(err)
		}
		c := NewNatsAdapter(Options{
			CredentialsBytes:  credsBytes,
			ServerCA:          mustLoadCAPool(t, tlsFix.CAFile),
			ClientCertificate: &cert,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := c.Connect(ctx, url); err != nil {
			t.Fatalf("Connect: %v", err)
		}
		c.Close()
	})
}

func TestConnectFailsWhenProvisioningDenied(t *testing.T) {
	tlsFix := natstest.GenerateTLSFixture(t)
	jwtFix := natstest.GenerateJWTFixture(t)
	url, _ := natstest.StartSecure(t, natstest.SecureOptions{TLS: tlsFix, JWT: jwtFix})
	creds := jwtFix.IssueUserCreds(t, denyAll())

	c := NewNatsAdapter(Options{
		CredentialsFile: creds,
		ServerCAFile:    tlsFix.CAFile,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx, url); err == nil {
		t.Fatal("Connect succeeded despite denied provisioning permissions, want error")
	}
}
