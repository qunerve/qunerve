package callerid

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/natspki"
)

// domain is a security domain: one authority and the certificates it issues.
type domain struct {
	ca   *natspki.CA
	pool *x509.CertPool
}

func newDomain(t *testing.T) *domain {
	t.Helper()
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatal("append CA to pool")
	}
	return &domain{ca: ca, pool: pool}
}

// identity issues a certificate naming node, as the peering authority does.
func (d *domain) identity(t *testing.T, node string) tls.Certificate {
	t.Helper()
	uri := &url.URL{Scheme: "spiffe", Host: spiffeTrustDomain, Path: "/" + node}
	certPEM, keyPEM, err := d.ca.IssueLeaf(node, nil,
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

func (d *domain) signer(t *testing.T, node string) *Signer {
	t.Helper()
	s, err := NewSigner(node, d.identity(t, node))
	if err != nil {
		t.Fatalf("NewSigner(%s): %v", node, err)
	}
	return s
}

func (d *domain) verifier(t *testing.T) *Verifier {
	t.Helper()
	v, err := NewVerifier(d.pool, 0)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

func sampleCall() Call {
	return Call{
		InvocationID:  "inv-1",
		CallerService: "orders",
		CalleeService: "inventory",
		Method:        "Reserve",
		Payload:       []byte("sku-42"),
	}
}

// A verified assertion names the signing node and the declared caller.
func TestVerifyEstablishesIdentity(t *testing.T) {
	d := newDomain(t)
	now := time.Now()

	assertion, err := d.signer(t, "api").Sign(sampleCall(), now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	identity, err := d.verifier(t).Verify(assertion, sampleCall(), "", now)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if identity.NodeID != "api" || identity.ServiceName != "orders" {
		t.Errorf("identity = %+v, want {api orders}", identity)
	}
}

// An assertion signed under a different authority is rejected, however
// well-formed it is.
func TestVerifyRejectsForeignAuthority(t *testing.T) {
	home, foreign := newDomain(t), newDomain(t)
	now := time.Now()

	assertion, err := foreign.signer(t, "api").Sign(sampleCall(), now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if _, err := home.verifier(t).Verify(assertion, sampleCall(), "", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Verify error = %v, want ErrInvalid", err)
	}
}

// A sidecar holding a valid certificate for one node cannot assert another
// node's identity: the asserted name must be the one its certificate carries.
// Nothing else catches this on the broker path, which has no transport
// identity to compare against.
func TestVerifyBindsAssertedNodeToCertificate(t *testing.T) {
	d := newDomain(t)
	now := time.Now()

	// Sign as "worker", then rewrite the asserted node to "api" and re-sign
	// with worker's own key — the shape a compromised sidecar would produce.
	worker := d.signer(t, "worker")
	env := envelope{
		NodeID:        "api",
		CallerService: "orders",
		InvocationID:  "inv-1",
		CalleeService: "inventory",
		Method:        "Reserve",
		PayloadDigest: digest([]byte("sku-42")),
		IssuedAtMilli: now.UnixMilli(),
		Chain:         worker.chain,
	}
	sig, err := worker.sign(env.signingInput())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	env.Signature = sig

	if _, err := d.verifier(t).Verify(encode(t, env), sampleCall(), "", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Verify error = %v, want ErrInvalid", err)
	}
}

// An assertion is usable for exactly the call it was made for. Reusing the
// invocation ID is not enough, because a replaying sidecar chooses it.
func TestVerifyRejectsAssertionMovedToAnotherCall(t *testing.T) {
	d := newDomain(t)
	now := time.Now()
	assertion, err := d.signer(t, "api").Sign(sampleCall(), now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	for _, tc := range []struct {
		name string
		call Call
	}{
		{"another invocation", Call{InvocationID: "inv-2", CalleeService: "inventory", Method: "Reserve", Payload: []byte("sku-42")}},
		{"another callee", Call{InvocationID: "inv-1", CalleeService: "billing", Method: "Reserve", Payload: []byte("sku-42")}},
		{"another method", Call{InvocationID: "inv-1", CalleeService: "inventory", Method: "Release", Payload: []byte("sku-42")}},
		{"another payload", Call{InvocationID: "inv-1", CalleeService: "inventory", Method: "Reserve", Payload: []byte("sku-99")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := d.verifier(t).Verify(assertion, tc.call, "", now); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Verify error = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestVerifyRejectsOutsideSkewWindow(t *testing.T) {
	d := newDomain(t)
	issued := time.Now()
	assertion, err := d.signer(t, "api").Sign(sampleCall(), issued)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	v := d.verifier(t)

	for _, tc := range []struct {
		name string
		at   time.Time
	}{
		{"too old", issued.Add(DefaultSkew + time.Second)},
		{"too far ahead", issued.Add(-DefaultSkew - time.Second)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := v.Verify(assertion, sampleCall(), "", tc.at); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Verify error = %v, want ErrInvalid", err)
			}
		})
	}

	if _, err := v.Verify(assertion, sampleCall(), "", issued.Add(DefaultSkew-time.Second)); err != nil {
		t.Errorf("Verify inside the window: %v", err)
	}
}

// On a connection whose certificate established one identity, an assertion
// naming another is refused even though it verifies on its own terms.
func TestVerifyRejectsAssertionAgainstDifferentPeer(t *testing.T) {
	d := newDomain(t)
	now := time.Now()
	assertion, err := d.signer(t, "api").Sign(sampleCall(), now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	v := d.verifier(t)

	if _, err := v.Verify(assertion, sampleCall(), "worker", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Verify error = %v, want ErrInvalid", err)
	}
	if _, err := v.Verify(assertion, sampleCall(), "api", now); err != nil {
		t.Errorf("Verify with the matching peer: %v", err)
	}
}

func TestVerifyRejectsTamperedSignature(t *testing.T) {
	d := newDomain(t)
	now := time.Now()
	assertion, err := d.signer(t, "api").Sign(sampleCall(), now)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	raw, err := base64.RawURLEncoding.DecodeString(assertion)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	env.Signature[0] ^= 0xff

	if _, err := d.verifier(t).Verify(encode(t, env), sampleCall(), "", now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Verify error = %v, want ErrInvalid", err)
	}
}

func TestVerifyRejectsGarbage(t *testing.T) {
	d := newDomain(t)
	v := d.verifier(t)
	now := time.Now()

	for _, tc := range []struct{ name, assertion string }{
		{"not base64", "!!!not-an-assertion!!!"},
		{"not json", base64.RawURLEncoding.EncodeToString([]byte("plain text"))},
		{"no certificate", encodeJSON(t, envelope{NodeID: "api"})},
		{"oversized", strings.Repeat("a", MaxAssertionBytes+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := v.Verify(tc.assertion, sampleCall(), "", now); !errors.Is(err, ErrInvalid) {
				t.Fatalf("Verify error = %v, want ErrInvalid", err)
			}
		})
	}
}

// A signer cannot be built on a certificate naming a different node: the
// mismatch is caught once, at construction, rather than at every receiver.
func TestNewSignerRequiresMatchingCertificate(t *testing.T) {
	d := newDomain(t)
	if _, err := NewSigner("api", d.identity(t, "worker")); err == nil {
		t.Fatal("NewSigner accepted a certificate naming another node")
	}
}

func TestSignedAssertionFitsItsBound(t *testing.T) {
	d := newDomain(t)
	assertion, err := d.signer(t, "api").Sign(sampleCall(), time.Now())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(assertion) > MaxAssertionBytes {
		t.Errorf("assertion is %d bytes, limit is %d", len(assertion), MaxAssertionBytes)
	}
}

func encode(t *testing.T, env envelope) string {
	t.Helper()
	return encodeJSON(t, env)
}

func encodeJSON(t *testing.T, env envelope) string {
	t.Helper()
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}
