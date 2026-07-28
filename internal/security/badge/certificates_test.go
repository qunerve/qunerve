package badge

import (
	"crypto/x509"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/natspki"
	"github.com/qunerve/qunerve/internal/security/layout"
)

// certFixture is a pair of independent CAs plus helpers to issue leaves from
// either, mirroring the two trust roots a real domain holds.
type certFixture struct {
	brokerCA  *natspki.CA
	peeringCA *natspki.CA
	anchors   Anchors
}

func newCertFixture(t *testing.T) certFixture {
	t.Helper()
	broker, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("broker CA: %v", err)
	}
	peering, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("peering CA: %v", err)
	}
	brokerPool := x509.NewCertPool()
	if !brokerPool.AppendCertsFromPEM(broker.CertPEM) {
		t.Fatal("parse broker CA")
	}
	peeringPool := x509.NewCertPool()
	if !peeringPool.AppendCertsFromPEM(peering.CertPEM) {
		t.Fatal("parse peering CA")
	}
	return certFixture{
		brokerCA:  broker,
		peeringCA: peering,
		anchors:   Anchors{BrokerCA: brokerPool, PeeringCA: peeringPool},
	}
}

// badgeWith builds a verified badge carrying the given certificate material,
// bypassing the signature path so these tests exercise only certificate
// validation.
func badgeWith(kind layout.Kind, name string, apply func(*Payload)) *Badge {
	p := Payload{
		Version:     Version,
		Kind:        kind,
		Name:        name,
		Credentials: "stub",
		NotBefore:   time.Now().Add(-time.Hour).Unix(),
		NotAfter:    time.Now().Add(24 * time.Hour).Unix(),
	}
	apply(&p)
	return &Badge{payload: p}
}

func TestClientCertificateHappyPath(t *testing.T) {
	f := newCertFixture(t)
	certPEM, keyPEM, err := f.brokerCA.IssueLeaf("api", nil, natspki.WithEKU(x509.ExtKeyUsageClientAuth))
	if err != nil {
		t.Fatal(err)
	}
	b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
		p.ClientCert, p.ClientKey = string(certPEM), string(keyPEM)
	})

	if _, err := b.ClientCertificate(f.anchors, time.Now()); err != nil {
		t.Fatalf("ClientCertificate: %v", err)
	}
}

func TestPeeringCertificateHappyPath(t *testing.T) {
	f := newCertFixture(t)
	uri, _ := url.Parse(peeringURI("api"))
	certPEM, keyPEM, err := f.peeringCA.IssueLeaf("api", nil,
		natspki.WithEKU(x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth),
		natspki.WithURISAN(uri))
	if err != nil {
		t.Fatal(err)
	}
	b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
		p.PeeringCert, p.PeeringKey = string(certPEM), string(keyPEM)
	})

	if _, err := b.PeeringCertificate(f.anchors, time.Now()); err != nil {
		t.Fatalf("PeeringCertificate: %v", err)
	}
}

// The signature covers the certificate bytes but says nothing about whether
// the certificate is usable. Each property is therefore checked on its own.
func TestEmbeddedCertificateChecks(t *testing.T) {
	f := newCertFixture(t)
	uri, _ := url.Parse(peeringURI("api"))

	t.Run("key does not match certificate", func(t *testing.T) {
		certPEM, _, err := f.brokerCA.IssueLeaf("api", nil, natspki.WithEKU(x509.ExtKeyUsageClientAuth))
		if err != nil {
			t.Fatal(err)
		}
		// A well-formed key from a different certificate.
		_, otherKeyPEM, err := f.brokerCA.IssueLeaf("api", nil, natspki.WithEKU(x509.ExtKeyUsageClientAuth))
		if err != nil {
			t.Fatal(err)
		}
		b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
			p.ClientCert, p.ClientKey = string(certPEM), string(otherKeyPEM)
		})
		if _, err := b.ClientCertificate(f.anchors, time.Now()); !errors.Is(err, ErrCertificate) {
			t.Fatalf("err = %v, want ErrCertificate", err)
		}
	})

	// Chain verification is what catches a certificate from another domain.
	// SAN or usage checks alone would accept it.
	t.Run("signed by a foreign CA", func(t *testing.T) {
		foreign, err := natspki.GenerateCA()
		if err != nil {
			t.Fatal(err)
		}
		certPEM, keyPEM, err := foreign.IssueLeaf("api", nil, natspki.WithEKU(x509.ExtKeyUsageClientAuth))
		if err != nil {
			t.Fatal(err)
		}
		b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
			p.ClientCert, p.ClientKey = string(certPEM), string(keyPEM)
		})
		err = mustFail(t, func() error { _, e := b.ClientCertificate(f.anchors, time.Now()); return e })
		if !strings.Contains(err.Error(), "does not chain") {
			t.Errorf("error does not name the cause: %v", err)
		}
	})

	// The two trust roots are separate on purpose: a compromised broker
	// certificate must not be presentable as a peer.
	t.Run("broker certificate offered as a peering identity", func(t *testing.T) {
		certPEM, keyPEM, err := f.brokerCA.IssueLeaf("api", nil,
			natspki.WithEKU(x509.ExtKeyUsageClientAuth), natspki.WithURISAN(uri))
		if err != nil {
			t.Fatal(err)
		}
		b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
			p.PeeringCert, p.PeeringKey = string(certPEM), string(keyPEM)
		})
		if _, err := b.PeeringCertificate(f.anchors, time.Now()); !errors.Is(err, ErrCertificate) {
			t.Fatalf("err = %v, want ErrCertificate", err)
		}
	})

	t.Run("expired", func(t *testing.T) {
		certPEM, keyPEM, err := f.brokerCA.IssueLeaf("api", nil,
			natspki.WithEKU(x509.ExtKeyUsageClientAuth), natspki.WithLeafLifetime(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
			p.ClientCert, p.ClientKey = string(certPEM), string(keyPEM)
		})
		if _, err := b.ClientCertificate(f.anchors, time.Now().Add(2*time.Hour)); !errors.Is(err, ErrCertificate) {
			t.Fatalf("err = %v, want ErrCertificate", err)
		}
	})

	// A certificate issued for one role must not be presentable in another.
	t.Run("wrong extended key usage", func(t *testing.T) {
		certPEM, keyPEM, err := f.brokerCA.IssueLeaf("api", []string{"localhost"},
			natspki.WithEKU(x509.ExtKeyUsageServerAuth))
		if err != nil {
			t.Fatal(err)
		}
		b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
			p.ClientCert, p.ClientKey = string(certPEM), string(keyPEM)
		})
		if _, err := b.ClientCertificate(f.anchors, time.Now()); !errors.Is(err, ErrCertificate) {
			t.Fatalf("err = %v, want ErrCertificate", err)
		}
	})

	// Without this check a badge signed for "api" could carry a peering
	// identity issued to "worker", and every other check would pass.
	t.Run("peering certificate names another actor", func(t *testing.T) {
		workerURI, _ := url.Parse(peeringURI("worker"))
		certPEM, keyPEM, err := f.peeringCA.IssueLeaf("worker", nil,
			natspki.WithEKU(x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth),
			natspki.WithURISAN(workerURI))
		if err != nil {
			t.Fatal(err)
		}
		b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
			p.PeeringCert, p.PeeringKey = string(certPEM), string(keyPEM)
		})
		err = mustFail(t, func() error { _, e := b.PeeringCertificate(f.anchors, time.Now()); return e })
		if !strings.Contains(err.Error(), "worker") || !strings.Contains(err.Error(), "api") {
			t.Errorf("error does not name both identities: %v", err)
		}
	})

	// A certificate carrying the expected identity alongside another would
	// satisfy a containment check while still speaking for someone else.
	t.Run("peering certificate carries an extra identity", func(t *testing.T) {
		extra, _ := url.Parse(peeringURI("worker"))
		certPEM, keyPEM, err := f.peeringCA.IssueLeaf("api", nil,
			natspki.WithEKU(x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth),
			natspki.WithURISAN(uri), natspki.WithURISAN(extra))
		if err != nil {
			t.Fatal(err)
		}
		b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
			p.PeeringCert, p.PeeringKey = string(certPEM), string(keyPEM)
		})
		if _, err := b.PeeringCertificate(f.anchors, time.Now()); !errors.Is(err, ErrCertificate) {
			t.Fatalf("err = %v, want ErrCertificate", err)
		}
	})

	t.Run("malformed PEM", func(t *testing.T) {
		b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
			p.ClientCert, p.ClientKey = "not pem", "not pem either"
		})
		if _, err := b.ClientCertificate(f.anchors, time.Now()); !errors.Is(err, ErrCertificate) {
			t.Fatalf("err = %v, want ErrCertificate", err)
		}
	})
}

func TestCertificateAccessorsRequireTheMaterial(t *testing.T) {
	f := newCertFixture(t)
	b := badgeWith(layout.KindSidecar, "api", func(*Payload) {})

	if _, err := b.ClientCertificate(f.anchors, time.Now()); !errors.Is(err, ErrCertificate) {
		t.Errorf("err = %v, want ErrCertificate", err)
	}
	if _, err := b.PeeringCertificate(f.anchors, time.Now()); !errors.Is(err, ErrCertificate) {
		t.Errorf("err = %v, want ErrCertificate", err)
	}
}

// A missing anchor must fail closed. Verifying against no roots would
// otherwise be indistinguishable from verifying against the right ones.
func TestMissingAnchorFailsClosed(t *testing.T) {
	f := newCertFixture(t)
	certPEM, keyPEM, err := f.brokerCA.IssueLeaf("api", nil, natspki.WithEKU(x509.ExtKeyUsageClientAuth))
	if err != nil {
		t.Fatal(err)
	}
	b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
		p.ClientCert, p.ClientKey = string(certPEM), string(keyPEM)
	})

	if _, err := b.ClientCertificate(Anchors{}, time.Now()); !errors.Is(err, ErrCertificate) {
		t.Fatalf("err = %v, want ErrCertificate", err)
	}
}

func mustFail(t *testing.T, fn func() error) error {
	t.Helper()
	err := fn()
	if err == nil {
		t.Fatal("expected an error")
	}
	if !errors.Is(err, ErrCertificate) {
		t.Fatalf("err = %v, want ErrCertificate", err)
	}
	return err
}

// Containment would have accepted these: each carries the wanted usage among
// others. Exactness must not.
func TestOverPrivilegedCertificatesAreRejected(t *testing.T) {
	f := newCertFixture(t)
	uri, _ := url.Parse(peeringURI("api"))

	t.Run("client certificate also carrying serverAuth", func(t *testing.T) {
		certPEM, keyPEM, err := f.brokerCA.IssueLeaf("api", []string{"localhost"},
			natspki.WithEKU(x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth))
		if err != nil {
			t.Fatal(err)
		}
		b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
			p.ClientCert, p.ClientKey = string(certPEM), string(keyPEM)
		})
		_, err = b.ClientCertificate(f.anchors, time.Now())
		if !errors.Is(err, ErrCertificate) {
			t.Fatalf("a client certificate also valid for serverAuth was accepted: err = %v", err)
		}
		if !strings.Contains(err.Error(), "exactly") {
			t.Errorf("error does not explain the exact-set requirement: %v", err)
		}
	})

	t.Run("peering certificate with an extra usage beyond client+server auth", func(t *testing.T) {
		certPEM, keyPEM, err := f.peeringCA.IssueLeaf("api", nil,
			natspki.WithEKU(x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageCodeSigning),
			natspki.WithURISAN(uri))
		if err != nil {
			t.Fatal(err)
		}
		b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
			p.PeeringCert, p.PeeringKey = string(certPEM), string(keyPEM)
		})
		if _, err := b.PeeringCertificate(f.anchors, time.Now()); !errors.Is(err, ErrCertificate) {
			t.Fatal("a peering certificate with an extra usage was accepted")
		}
	})

	t.Run("client certificate missing clientAuth entirely", func(t *testing.T) {
		certPEM, keyPEM, err := f.brokerCA.IssueLeaf("api", []string{"localhost"},
			natspki.WithEKU(x509.ExtKeyUsageServerAuth))
		if err != nil {
			t.Fatal(err)
		}
		b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
			p.ClientCert, p.ClientKey = string(certPEM), string(keyPEM)
		})
		if _, err := b.ClientCertificate(f.anchors, time.Now()); !errors.Is(err, ErrCertificate) {
			t.Fatal("a certificate lacking clientAuth was accepted as a client certificate")
		}
	})

	t.Run("peering certificate missing serverAuth", func(t *testing.T) {
		certPEM, keyPEM, err := f.peeringCA.IssueLeaf("api", nil,
			natspki.WithEKU(x509.ExtKeyUsageClientAuth), natspki.WithURISAN(uri))
		if err != nil {
			t.Fatal(err)
		}
		b := badgeWith(layout.KindSidecar, "api", func(p *Payload) {
			p.PeeringCert, p.PeeringKey = string(certPEM), string(keyPEM)
		})
		if _, err := b.PeeringCertificate(f.anchors, time.Now()); !errors.Is(err, ErrCertificate) {
			t.Fatal("a peering certificate missing serverAuth was accepted")
		}
	})
}
