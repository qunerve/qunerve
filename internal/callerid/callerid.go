package callerid

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/qunerve/qunerve/internal/core/payload"
)

// ErrInvalid classifies every rejection of a present assertion: a broken
// signature, a chain that does not reach the authority, a certificate that
// does not name the asserted node, a binding that does not match the call
// being delivered, or a timestamp outside the skew window. Callers branch on
// it to tell a bad assertion from a missing one, which are admitted
// differently.
var ErrInvalid = errors.New("caller assertion rejected")

// DefaultSkew is how far an assertion's issue time may sit from the
// verifier's clock in either direction. It absorbs ordinary clock drift
// between sidecars while bounding how long a captured assertion stays usable
// for replaying the identical call.
const DefaultSkew = 30 * time.Second

// MaxAssertionBytes bounds an encoded assertion. The assertion is
// runtime-injected metadata riding on the same messages as application data,
// and signing happens after the message has been sized, so an unbounded
// certificate chain would let signing push a message past a limit the runtime
// has already promised an application it can use in full.
//
// It is exactly the share of the runtime metadata budget reserved for it, so
// the bound enforced here and the space set aside for it cannot drift apart.
// A P-256 chain encodes well inside this.
const MaxAssertionBytes = payload.MaxCallerAssertionBytes

// spiffeTrustDomain is the authority component of an identity URI. It
// mirrors internal/auth/identity.PeeringURI and internal/peering's own
// unexported copy of the same format — neither package has reason to depend
// on the other merely to agree on a string.
const spiffeTrustDomain = "qunerve"

// Call is the invocation an assertion is bound to. Every field is covered by
// the signature, so a verifier reconstructing a Call from the invocation it
// is actually delivering will disagree with any assertion built for a
// different one.
type Call struct {
	InvocationID  string
	CallerService string
	CalleeService string
	Method        string
	Payload       []byte
}

// Identity is what verification yields: the node that signed, and the
// service name that node asserted on its caller's behalf.
type Identity struct {
	NodeID      string
	ServiceName string
}

// Signer issues assertions for one sidecar, using the private key backing
// its identity certificate. The key never leaves the process.
type Signer struct {
	nodeID string
	chain  [][]byte
	key    crypto.Signer
	algo   x509.SignatureAlgorithm
}

// NewSigner binds a signer to nodeID and the certificate identifying it. The
// certificate must carry exactly the identity URI for nodeID: a sidecar that
// could sign a name other than the one it holds would make the node identity
// a claim rather than a fact, and the failure would surface at every
// receiver instead of here.
func NewSigner(nodeID string, cert tls.Certificate) (*Signer, error) {
	if nodeID == "" {
		return nil, errors.New("caller identity: node ID is empty")
	}
	if len(cert.Certificate) == 0 {
		return nil, errors.New("caller identity: certificate carries no chain")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("caller identity: parse leaf certificate: %w", err)
	}
	if err := requireIdentityURI(leaf, nodeID); err != nil {
		return nil, fmt.Errorf("caller identity: %w", err)
	}
	key, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("caller identity: private key is %T, which cannot sign", cert.PrivateKey)
	}
	algo, err := signatureAlgorithm(leaf)
	if err != nil {
		return nil, fmt.Errorf("caller identity: %w", err)
	}
	return &Signer{nodeID: nodeID, chain: cert.Certificate, key: key, algo: algo}, nil
}

// NodeID is the identity this signer asserts.
func (s *Signer) NodeID() string { return s.nodeID }

// Sign returns the encoded assertion for call, issued at now. The result is
// a metadata value: printable, self-delimiting, and bounded by
// MaxAssertionBytes.
func (s *Signer) Sign(call Call, now time.Time) (string, error) {
	env := envelope{
		NodeID:        s.nodeID,
		CallerService: call.CallerService,
		InvocationID:  call.InvocationID,
		CalleeService: call.CalleeService,
		Method:        call.Method,
		PayloadDigest: digest(call.Payload),
		IssuedAtMilli: now.UnixMilli(),
		Chain:         s.chain,
	}

	sig, err := s.sign(env.signingInput())
	if err != nil {
		return "", fmt.Errorf("caller identity: sign assertion: %w", err)
	}
	env.Signature = sig

	encoded, err := json.Marshal(env)
	if err != nil {
		return "", fmt.Errorf("caller identity: encode assertion: %w", err)
	}
	out := base64.RawURLEncoding.EncodeToString(encoded)
	if len(out) > MaxAssertionBytes {
		return "", fmt.Errorf("caller identity: assertion is %d bytes, limit is %d", len(out), MaxAssertionBytes)
	}
	return out, nil
}

// sign produces a signature over msg in the form the leaf's own public key
// can check. Ed25519 signs the message itself; the hash-then-sign algorithms
// sign its digest.
func (s *Signer) sign(msg []byte) ([]byte, error) {
	if s.algo == x509.PureEd25519 {
		return s.key.Sign(rand.Reader, msg, crypto.Hash(0))
	}
	sum := sha256.Sum256(msg)
	return s.key.Sign(rand.Reader, sum[:], crypto.SHA256)
}

// Verifier checks assertions against the authority that issues identity
// certificates.
type Verifier struct {
	pool *x509.CertPool
	skew time.Duration
}

// NewVerifier builds a verifier over the issuing authority's trust anchor. A
// zero skew takes DefaultSkew.
func NewVerifier(pool *x509.CertPool, skew time.Duration) (*Verifier, error) {
	if pool == nil {
		return nil, errors.New("caller identity: no certificate authority to verify against")
	}
	if skew <= 0 {
		skew = DefaultSkew
	}
	return &Verifier{pool: pool, skew: skew}, nil
}

// Verify checks an encoded assertion against the call actually being
// delivered and returns the identity it establishes.
//
// peerNodeID is the identity the transport itself established for this
// call — the certificate presented on a direct peer connection — or empty
// where the transport establishes none, as a message broker does. When
// present it must equal the asserted node, which catches a sidecar that
// holds a valid identity attempting to speak as another.
//
// Every failure wraps ErrInvalid.
func (v *Verifier) Verify(encoded string, call Call, peerNodeID string, now time.Time) (Identity, error) {
	if len(encoded) > MaxAssertionBytes {
		return Identity{}, fmt.Errorf("%w: assertion is %d bytes, limit is %d", ErrInvalid, len(encoded), MaxAssertionBytes)
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: not a valid encoding: %v", ErrInvalid, err)
	}
	var env envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return Identity{}, fmt.Errorf("%w: malformed assertion: %v", ErrInvalid, err)
	}

	leaf, err := v.verifyChain(env.Chain, now)
	if err != nil {
		return Identity{}, err
	}
	// The asserted node is only a fact once it is the name the signing
	// certificate carries. Without this the broker path, which has no
	// transport identity to fall back on, would accept any domain member
	// asserting any other member's name.
	if err := requireIdentityURI(leaf, env.NodeID); err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	algo, err := signatureAlgorithm(leaf)
	if err != nil {
		return Identity{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if err := leaf.CheckSignature(algo, env.signingInput(), env.Signature); err != nil {
		return Identity{}, fmt.Errorf("%w: signature does not verify: %v", ErrInvalid, err)
	}

	if err := env.matches(call); err != nil {
		return Identity{}, err
	}
	issued := time.UnixMilli(env.IssuedAtMilli)
	if delta := now.Sub(issued); delta > v.skew || delta < -v.skew {
		return Identity{}, fmt.Errorf("%w: issued %s, outside the %s skew window",
			ErrInvalid, issued.UTC().Format(time.RFC3339Nano), v.skew)
	}
	if peerNodeID != "" && peerNodeID != env.NodeID {
		return Identity{}, fmt.Errorf("%w: asserts node %q over a connection established as %q",
			ErrInvalid, env.NodeID, peerNodeID)
	}

	return Identity{NodeID: env.NodeID, ServiceName: env.CallerService}, nil
}

// verifyChain resolves the assertion's own chain against the authority. The
// chain travels with the assertion because a certificate pool cannot say
// which key signed, and a broker delivers no certificate of its own.
func (v *Verifier) verifyChain(chain [][]byte, now time.Time) (*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, fmt.Errorf("%w: assertion carries no certificate", ErrInvalid)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, fmt.Errorf("%w: leaf certificate is unparseable: %v", ErrInvalid, err)
	}
	intermediates := x509.NewCertPool()
	for _, der := range chain[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("%w: intermediate certificate is unparseable: %v", ErrInvalid, err)
		}
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.pool,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, fmt.Errorf("%w: certificate does not chain to the authority: %v", ErrInvalid, err)
	}
	return leaf, nil
}

// envelope is the wire form: the signed statement, the signature over it,
// and the chain a verifier needs to check that signature.
type envelope struct {
	NodeID        string   `json:"node"`
	CallerService string   `json:"caller,omitempty"`
	InvocationID  string   `json:"inv"`
	CalleeService string   `json:"callee"`
	Method        string   `json:"method"`
	PayloadDigest []byte   `json:"digest"`
	IssuedAtMilli int64    `json:"iat"`
	Chain         [][]byte `json:"chain"`
	Signature     []byte   `json:"sig"`
}

// signingInput is the exact byte sequence the signature covers. Fields are
// length-prefixed rather than concatenated, so no combination of field
// values can produce the input of a different statement, and the encoding of
// the envelope around them is irrelevant to what was signed.
func (e *envelope) signingInput() []byte {
	var out []byte
	out = append(out, "qunerve-caller-assertion-v1\x00"...)
	for _, field := range [][]byte{
		[]byte(e.NodeID),
		[]byte(e.CallerService),
		[]byte(e.InvocationID),
		[]byte(e.CalleeService),
		[]byte(e.Method),
		e.PayloadDigest,
	} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(field)))
		out = append(out, field...)
	}
	return binary.BigEndian.AppendUint64(out, uint64(e.IssuedAtMilli))
}

// matches rejects an assertion built for some other call. This is what stops
// a captured assertion being attached to a different invocation: the
// replaying sidecar controls the invocation ID it sends, so the ID alone
// proves nothing, and the callee, method, and payload must be checked too.
func (e *envelope) matches(call Call) error {
	switch {
	case e.InvocationID != call.InvocationID:
		return fmt.Errorf("%w: binds invocation %q, delivering %q", ErrInvalid, e.InvocationID, call.InvocationID)
	case e.CalleeService != call.CalleeService:
		return fmt.Errorf("%w: binds service %q, delivering %q", ErrInvalid, e.CalleeService, call.CalleeService)
	case e.Method != call.Method:
		return fmt.Errorf("%w: binds method %q, delivering %q", ErrInvalid, e.Method, call.Method)
	}
	want := digest(call.Payload)
	if subtle.ConstantTimeCompare(e.PayloadDigest, want) != 1 {
		return fmt.Errorf("%w: payload does not match the signed digest", ErrInvalid)
	}
	return nil
}

func digest(payload []byte) []byte {
	sum := sha256.Sum256(payload)
	return sum[:]
}

// requireIdentityURI insists leaf carries exactly one URI SAN naming
// nodeID. Requiring exactly one closes the case a containment check would
// admit, where a certificate naming several identities could be presented as
// any one of them.
func requireIdentityURI(leaf *x509.Certificate, nodeID string) error {
	want := (&url.URL{Scheme: "spiffe", Host: spiffeTrustDomain, Path: "/" + nodeID}).String()
	if len(leaf.URIs) != 1 {
		return fmt.Errorf("certificate carries %d URI SAN(s), want exactly one (%s)", len(leaf.URIs), want)
	}
	if got := leaf.URIs[0].String(); got != want {
		return fmt.Errorf("certificate identifies %q, want %q", got, want)
	}
	return nil
}

// signatureAlgorithm reports how a certificate's own key signs. Identity
// certificates are issued on P-256; Ed25519 is accepted because the security
// domain already uses it for badge signing and a verifier that silently
// failed on it would be a confusing failure far from its cause.
func signatureAlgorithm(leaf *x509.Certificate) (x509.SignatureAlgorithm, error) {
	switch leaf.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return x509.ECDSAWithSHA256, nil
	case ed25519.PublicKey:
		return x509.PureEd25519, nil
	default:
		return 0, fmt.Errorf("certificate key type %T cannot sign caller assertions", leaf.PublicKey)
	}
}
