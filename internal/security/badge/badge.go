package badge

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/qunerve/qunerve/internal/security/layout"
)

// Version is the only badge schema version accepted. There is no migration
// path: an unknown version is refused rather than guessed at.
const Version = 1

// signingAlgorithm is the only algorithm this package will verify.
//
// Pinning it is what prevents algorithm confusion: a token is rejected before
// any signature check if its header names something else, so an attacker
// cannot choose a weaker algorithm — or "none" — by editing the header.
const signingAlgorithm = "Ed25519"

// tokenType distinguishes a badge from any other Ed25519-signed token that
// might be presented to the same verifier.
const tokenType = "qunerve-badge"

// Armour delimiters. A badge is a secret artifact and shares the shape of the
// NATS credentials it carries, so it looks familiar beside them.
const (
	armourBegin = "-----BEGIN QUNERVE BADGE-----"
	armourEnd   = "-----END QUNERVE BADGE-----"
)

// Size limits, all applied before any allocation or parsing.
//
// A verifier reads files it does not control — from a mounted directory, in
// production, populated by something outside this process. Bounding the work
// before doing it is what keeps a malformed or hostile file from becoming
// memory pressure rather than an error.
const (
	// maxArmouredBytes bounds the whole file. A badge holding a credential
	// and two certificate pairs is a few kilobytes.
	maxArmouredBytes = 128 * 1024
	// maxHeaderEncoded bounds the first segment. The header has two short
	// fields; anything larger is not one.
	maxHeaderEncoded = 512
	// maxPayloadEncoded bounds the claims segment.
	maxPayloadEncoded = 96 * 1024
	// signatureEncoded is the exact encoded length of an Ed25519 signature.
	// It is a fixed size, so this is an equality check rather than a bound.
	signatureEncoded = 86 // base64url, unpadded, of 64 bytes
)

var (
	// ErrMalformed reports a badge that is not structurally a badge.
	ErrMalformed = errors.New("malformed badge")
	// ErrSignature reports a badge whose signature does not verify against
	// the supplied verifier.
	ErrSignature = errors.New("badge signature does not verify")
	// ErrExpired reports a badge outside its validity window.
	ErrExpired = errors.New("badge is not currently valid")
	// ErrWrongKind reports a badge of a kind the consumer does not accept.
	ErrWrongKind = errors.New("badge is the wrong kind")
	// ErrWrongName reports a badge whose signed name is not the one the
	// consumer resolved it for.
	ErrWrongName = errors.New("badge belongs to another actor")
)

// header is the token's first segment.
type header struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
}

// Payload is a badge's claims: an identity, and nothing that names a place.
//
// Every field here answers "who is this?". None answers "where is anything?".
// That is the property that lets a badge be issued before a deployment exists
// and survive the deployment moving; TestPayloadCarriesNoEndpoint asserts it
// by reflection so a future field cannot quietly break it.
type Payload struct {
	Version int         `json:"version"`
	Kind    layout.Kind `json:"kind"`
	Name    string      `json:"name"`

	// Credentials is the actor's NATS user credential, in the standard
	// .creds format.
	Credentials string `json:"credentials"`

	// ClientCert and ClientKey authenticate this actor to the broker when
	// the domain requires client certificates. A client certificate carries
	// no subject alternative names: it authenticates a caller, and a caller
	// has no address.
	ClientCert string `json:"client_cert,omitempty"`
	ClientKey  string `json:"client_key,omitempty"`

	// PeeringCert and PeeringKey are a sidecar's peering identity. The
	// certificate names its holder in a URI SAN rather than a DNS name, so
	// it identifies without locating.
	PeeringCert string `json:"peering_cert,omitempty"`
	PeeringKey  string `json:"peering_key,omitempty"`

	NotBefore int64 `json:"not_before"`
	NotAfter  int64 `json:"not_after"`
}

// validate checks the claims that must hold regardless of signature.
func (p *Payload) validate() error {
	var errs []error
	if p.Version != Version {
		errs = append(errs, fmt.Errorf("version %d is not supported (expected %d)", p.Version, Version))
	}
	if !p.Kind.Valid() {
		errs = append(errs, fmt.Errorf("kind %q is not a badge kind", p.Kind))
	}
	if !layout.ValidName(p.Name) {
		errs = append(errs, fmt.Errorf("name %q must be non-empty and use only letters, digits, '-', or '_'", p.Name))
	}
	if p.Credentials == "" {
		errs = append(errs, errors.New("credentials are required"))
	}
	if p.NotBefore == 0 || p.NotAfter == 0 {
		errs = append(errs, errors.New("not_before and not_after are required"))
	} else if p.NotAfter <= p.NotBefore {
		errs = append(errs, errors.New("not_after must be later than not_before"))
	}
	// A certificate without its key, or a key without its certificate, is
	// never usable and always means the badge was assembled wrongly.
	if (p.ClientCert == "") != (p.ClientKey == "") {
		errs = append(errs, errors.New("client_cert and client_key must both be present or both absent"))
	}
	if (p.PeeringCert == "") != (p.PeeringKey == "") {
		errs = append(errs, errors.New("peering_cert and peering_key must both be present or both absent"))
	}
	// Only a sidecar peers. An operator badge carrying a peering identity
	// was minted by something that did not understand the kinds.
	if p.Kind == layout.KindOperator && p.PeeringCert != "" {
		errs = append(errs, errors.New("an operator badge must not carry a peering identity"))
	}
	return errors.Join(errs...)
}

// SigningInput encodes a payload and returns the exact bytes to be signed:
// base64url(header) "." base64url(payload).
//
// The signer signs precisely this and nothing else, and a verifier checks the
// same range as it appeared on disk. Encoding once and signing those bytes is
// what removes the question of whether two encodings of the same claims are
// the same document.
func SigningInput(p Payload) ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("badge payload: %w", err)
	}
	headerJSON, err := json.Marshal(header{Algorithm: signingAlgorithm, Type: tokenType})
	if err != nil {
		return nil, fmt.Errorf("encode badge header: %w", err)
	}
	payloadJSON, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("encode badge payload: %w", err)
	}

	enc := base64.RawURLEncoding
	out := make([]byte, 0, enc.EncodedLen(len(headerJSON))+1+enc.EncodedLen(len(payloadJSON)))
	out = enc.AppendEncode(out, headerJSON)
	out = append(out, '.')
	out = enc.AppendEncode(out, payloadJSON)
	return out, nil
}

// Assemble joins a signing input and its signature into an armoured badge.
// The signature comes from whoever holds the signing key; this package never
// sees one.
func Assemble(signingInput, signature []byte) ([]byte, error) {
	if len(signature) != ed25519.SignatureSize {
		return nil, fmt.Errorf("badge signature is %d bytes, want %d", len(signature), ed25519.SignatureSize)
	}
	var buf bytes.Buffer
	buf.WriteString(armourBegin)
	buf.WriteByte('\n')
	buf.Write(wrap(append(append(append([]byte{}, signingInput...), '.'),
		[]byte(base64.RawURLEncoding.EncodeToString(signature))...)))
	buf.WriteString(armourEnd)
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

// wrap breaks a long token into fixed-width lines so a badge reads like the
// PEM and NATS credential files it sits beside.
func wrap(token []byte) []byte {
	const width = 64
	var out bytes.Buffer
	for len(token) > width {
		out.Write(token[:width])
		out.WriteByte('\n')
		token = token[width:]
	}
	out.Write(token)
	out.WriteByte('\n')
	return out.Bytes()
}

// Token is a structurally valid badge whose signature has not been checked.
//
// Its claims are deliberately unreachable. A caller holding a Token has
// verified nothing, and the only way forward is Verify — so unverified
// attacker-controlled values cannot be read by accident.
type Token struct {
	// signed is the exact header.payload byte range from the file. The
	// signature is checked against this, never against a re-encoding.
	signed    []byte
	signature []byte
	payload   Payload
}

// Parse decodes and structurally validates a badge without verifying it.
//
// Every bound is applied before the work it bounds: the file size before
// reading segments, each segment's encoded length before decoding it, and the
// header before the payload — so a hostile file is rejected having caused
// only the allocation its own size already implied.
func Parse(armoured []byte) (*Token, error) {
	if len(armoured) > maxArmouredBytes {
		return nil, fmt.Errorf("%w: %d bytes exceeds the %d byte limit", ErrMalformed, len(armoured), maxArmouredBytes)
	}
	body, err := unarmour(armoured)
	if err != nil {
		return nil, err
	}

	// Exactly three segments. SplitN with a 4th would silently accept a
	// trailing one.
	firstDot := bytes.IndexByte(body, '.')
	lastDot := bytes.LastIndexByte(body, '.')
	if firstDot < 0 || lastDot == firstDot {
		return nil, fmt.Errorf("%w: expected three dot-separated segments", ErrMalformed)
	}
	headerSeg, payloadSeg, signatureSeg := body[:firstDot], body[firstDot+1:lastDot], body[lastDot+1:]
	if bytes.IndexByte(payloadSeg, '.') >= 0 {
		return nil, fmt.Errorf("%w: expected three dot-separated segments", ErrMalformed)
	}

	if len(headerSeg) == 0 || len(headerSeg) > maxHeaderEncoded {
		return nil, fmt.Errorf("%w: header segment is %d bytes, want 1..%d", ErrMalformed, len(headerSeg), maxHeaderEncoded)
	}
	if len(payloadSeg) == 0 || len(payloadSeg) > maxPayloadEncoded {
		return nil, fmt.Errorf("%w: payload segment is %d bytes, want 1..%d", ErrMalformed, len(payloadSeg), maxPayloadEncoded)
	}
	if len(signatureSeg) != signatureEncoded {
		return nil, fmt.Errorf("%w: signature segment is %d bytes, want %d", ErrMalformed, len(signatureSeg), signatureEncoded)
	}

	// The header is checked before the payload is decoded. A token naming an
	// algorithm we do not implement is rejected without parsing anything an
	// attacker chose the size of.
	headerJSON, err := decodeSegment(headerSeg, "header")
	if err != nil {
		return nil, err
	}
	var h header
	if err := strictUnmarshal(headerJSON, &h); err != nil {
		return nil, fmt.Errorf("%w: header: %w", ErrMalformed, err)
	}
	if h.Algorithm != signingAlgorithm {
		return nil, fmt.Errorf("%w: algorithm %q is not accepted (expected %q)", ErrMalformed, h.Algorithm, signingAlgorithm)
	}
	if h.Type != tokenType {
		return nil, fmt.Errorf("%w: type %q is not a badge (expected %q)", ErrMalformed, h.Type, tokenType)
	}

	payloadJSON, err := decodeSegment(payloadSeg, "payload")
	if err != nil {
		return nil, err
	}
	var p Payload
	if err := strictUnmarshal(payloadJSON, &p); err != nil {
		return nil, fmt.Errorf("%w: payload: %w", ErrMalformed, err)
	}
	if err := p.validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}

	signature, err := decodeSegment(signatureSeg, "signature")
	if err != nil {
		return nil, err
	}

	return &Token{
		// The signed range is taken from the file, not rebuilt. Re-encoding
		// here would verify a document that may differ from the one on disk.
		signed:    body[:lastDot],
		signature: signature,
		payload:   p,
	}, nil
}

// Verify checks the signature against the anchored verifier and the validity
// window against now, returning the claims only if both hold.
//
// The verifier is supplied by the caller and resolved separately — never read
// from the badge. A badge that carried its own verifier would attest only to
// itself.
func (t *Token) Verify(verifier ed25519.PublicKey, now time.Time) (*Badge, error) {
	if len(verifier) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("badge verifier is %d bytes, want %d", len(verifier), ed25519.PublicKeySize)
	}
	if !ed25519.Verify(verifier, t.signed, t.signature) {
		return nil, ErrSignature
	}
	if now.Before(time.Unix(t.payload.NotBefore, 0)) {
		return nil, fmt.Errorf("%w: not valid until %s", ErrExpired,
			time.Unix(t.payload.NotBefore, 0).UTC().Format(time.RFC3339))
	}
	if !now.Before(time.Unix(t.payload.NotAfter, 0)) {
		return nil, fmt.Errorf("%w: expired %s — reissue it in the security domain with "+
			"`qunerve security badge reissue %s %s`", ErrExpired,
			time.Unix(t.payload.NotAfter, 0).UTC().Format(time.RFC3339), t.payload.Kind, t.payload.Name)
	}
	return &Badge{payload: t.payload}, nil
}

// Badge is a verified badge: the domain issued these exact bytes and they are
// currently valid.
//
// That is all it means. Whether an embedded certificate is well-formed,
// current, chains to the right authority, or belongs to this same actor is a
// separate question, answered by Certificates.
type Badge struct{ payload Payload }

func (b *Badge) Kind() layout.Kind { return b.payload.Kind }
func (b *Badge) Name() string      { return b.payload.Name }
func (b *Badge) NotAfter() time.Time {
	return time.Unix(b.payload.NotAfter, 0)
}

// Credentials is the actor's NATS user credential.
func (b *Badge) Credentials() []byte { return []byte(b.payload.Credentials) }

// HasClientCertificate reports whether this badge carries broker client
// material, which follows the domain's issuance policy.
func (b *Badge) HasClientCertificate() bool { return b.payload.ClientCert != "" }

// HasPeeringIdentity reports whether this badge carries a peering identity.
func (b *Badge) HasPeeringIdentity() bool { return b.payload.PeeringCert != "" }

// RequireKind rejects a badge of the wrong kind before it is used to connect.
// A sidecar must refuse an operator badge and ctl must refuse a sidecar's.
func (b *Badge) RequireKind(want layout.Kind) error {
	if b.payload.Kind != want {
		return fmt.Errorf("%w: this is a %s badge, expected %s", ErrWrongKind, b.payload.Kind, want)
	}
	return nil
}

// RequireName rejects a badge issued to a different actor.
//
// This is what makes a renamed file useless: the name is inside the signed
// payload, so copying api.badge to worker.badge produces a badge that
// verifies perfectly and is refused here.
func (b *Badge) RequireName(want string) error {
	if b.payload.Name != want {
		return fmt.Errorf("%w: this badge was issued to %q, but was resolved as %q",
			ErrWrongName, b.payload.Name, want)
	}
	return nil
}

// unarmour extracts the token body from between the armour delimiters,
// discarding line breaks.
// isBodyByte reports whether c may appear in the token body: the base64url
// alphabet, the two segment separators, or nothing else. Space and tab are
// deliberately excluded — a badge is machine-written and machine-read, and
// tolerating incidental whitespace inside the token would also tolerate
// whitespace an attacker inserted to move bytes across a naive boundary
// check.
func isBodyByte(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	case c == '-', c == '_', c == '.':
		return true
	default:
		return false
	}
}

// unarmour extracts the token body from between the armour delimiters.
//
// Parsing is strict in every direction: nothing but whitespace may appear
// before the opening delimiter or after the closing one, the delimiters must
// each appear exactly once — so two concatenated badges are rejected rather
// than silently merged or truncated — and the only bytes permitted inside the
// body are the token alphabet and line breaks. Anything else, including a
// stray space or tab, is refused rather than stripped.
func unarmour(armoured []byte) ([]byte, error) {
	text := string(bytes.TrimSpace(armoured))
	if !strings.HasPrefix(text, armourBegin) {
		return nil, fmt.Errorf("%w: must begin with %s", ErrMalformed, armourBegin)
	}
	if !strings.HasSuffix(text, armourEnd) {
		return nil, fmt.Errorf("%w: must end with %s", ErrMalformed, armourEnd)
	}
	inner := text[len(armourBegin) : len(text)-len(armourEnd)]

	// A second occurrence of either delimiter inside the body means two
	// badges were concatenated, or one is nested in another. Neither is a
	// single badge, and treating the first pair found as "the" badge would
	// silently discard whatever followed it.
	if strings.Contains(inner, armourBegin) || strings.Contains(inner, armourEnd) {
		return nil, fmt.Errorf("%w: contains more than one badge", ErrMalformed)
	}

	body := make([]byte, 0, len(inner))
	for i := 0; i < len(inner); i++ {
		c := inner[i]
		if c == '\n' || c == '\r' {
			continue
		}
		if !isBodyByte(c) {
			return nil, fmt.Errorf("%w: unexpected byte %q inside the token body", ErrMalformed, c)
		}
		body = append(body, c)
	}
	if len(body) == 0 {
		return nil, fmt.Errorf("%w: empty badge body", ErrMalformed)
	}
	return body, nil
}

// decodeSegment base64url-decodes one segment, having already bounded it.
func decodeSegment(segment []byte, what string) ([]byte, error) {
	out := make([]byte, base64.RawURLEncoding.DecodedLen(len(segment)))
	n, err := base64.RawURLEncoding.Decode(out, segment)
	if err != nil {
		return nil, fmt.Errorf("%w: %s is not valid base64url: %w", ErrMalformed, what, err)
	}
	return out[:n], nil
}
