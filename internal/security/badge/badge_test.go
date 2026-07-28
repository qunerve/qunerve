package badge

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/security/layout"
)

// signer is a test stand-in for the authority: it holds a key and produces
// badges the same way identity.SignBadge does.
type signer struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func newSigner(t *testing.T) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return signer{priv: priv, pub: pub}
}

func (s signer) sign(t *testing.T, p Payload) []byte {
	t.Helper()
	input, err := SigningInput(p)
	if err != nil {
		t.Fatalf("SigningInput: %v", err)
	}
	armoured, err := Assemble(input, ed25519.Sign(s.priv, input))
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	return armoured
}

func validPayload() Payload {
	now := time.Now()
	return Payload{
		Version:     Version,
		Kind:        layout.KindSidecar,
		Name:        "api",
		Credentials: "-----BEGIN NATS USER JWT-----\nstub\n------END NATS USER JWT------\n",
		NotBefore:   now.Add(-time.Hour).Unix(),
		NotAfter:    now.Add(90 * 24 * time.Hour).Unix(),
	}
}

func TestRoundTrip(t *testing.T) {
	s := newSigner(t)
	armoured := s.sign(t, validPayload())

	tok, err := Parse(armoured)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	b, err := tok.Verify(s.pub, time.Now())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if b.Name() != "api" || b.Kind() != layout.KindSidecar {
		t.Errorf("got %s/%s, want sidecar/api", b.Kind(), b.Name())
	}
	if len(b.Credentials()) == 0 {
		t.Error("credentials did not survive the round trip")
	}
}

// --- Guardrail 1: verify the bytes on disk, never a re-encoding -------------

// A verifier that re-encoded parsed claims before checking the signature
// would accept a document it never actually validated. Whitespace inside the
// encoded payload is the cheapest way to prove which one is happening: the
// claims are identical, the bytes are not.
func TestVerifyChecksTheBytesOnDiskNotAReEncoding(t *testing.T) {
	s := newSigner(t)
	p := validPayload()

	input, err := SigningInput(p)
	if err != nil {
		t.Fatal(err)
	}
	signature := ed25519.Sign(s.priv, input)

	// Re-encode the same claims with different bytes, and pair them with the
	// signature over the original.
	parts := strings.SplitN(string(input), ".", 2)
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	spaced := strings.Replace(string(payloadJSON), `{"version"`, `{ "version"`, 1)
	if spaced == string(payloadJSON) {
		t.Fatal("test setup: payload not altered")
	}
	forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(spaced))

	armoured, err := Assemble([]byte(forged), signature)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := Parse(armoured)
	if err != nil {
		// Rejected at parse is also correct; the point is it must not verify.
		return
	}
	if _, err := tok.Verify(s.pub, time.Now()); !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature — the signature was checked against re-encoded claims, "+
			"not the bytes that were signed", err)
	}
}

func TestTamperedPayloadIsRejected(t *testing.T) {
	s := newSigner(t)
	armoured := s.sign(t, validPayload())

	// Flip the badge from a sidecar to an operator by editing the encoded
	// payload — the escalation the signature exists to prevent.
	tampered := strings.Replace(string(armoured), "c2lkZWNhc", "b3BlcmF0b", 1)
	tok, err := Parse([]byte(tampered))
	if err != nil {
		return // rejected structurally, which is fine
	}
	if _, err := tok.Verify(s.pub, time.Now()); err == nil {
		t.Fatal("a tampered badge verified")
	}
}

func TestVerifyRejectsAnotherDomainsVerifier(t *testing.T) {
	s := newSigner(t)
	other := newSigner(t)
	armoured := s.sign(t, validPayload())

	tok, err := Parse(armoured)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tok.Verify(other.pub, time.Now()); !errors.Is(err, ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
}

// --- Guardrail 2: duplicate JSON fields ------------------------------------

// DisallowUnknownFields does not catch duplicates: encoding/json keeps the
// last value silently. For a signed document that means two readers can
// disagree about what was signed, with a valid signature over both readings.
func TestDuplicateFieldsAreRejected(t *testing.T) {
	s := newSigner(t)
	p := validPayload()
	input, err := SigningInput(p)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.SplitN(string(input), ".", 2)
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}

	// A second "kind", claiming operator. encoding/json alone takes the last.
	duped := strings.Replace(string(payloadJSON), `"kind":"sidecar"`,
		`"kind":"sidecar","kind":"operator"`, 1)
	if duped == string(payloadJSON) {
		t.Fatal("test setup: payload not altered")
	}
	forged := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(duped))

	// Sign the forgery properly, so only the duplicate check can reject it.
	armoured, err := Assemble([]byte(forged), ed25519.Sign(s.priv, []byte(forged)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(armoured); err == nil {
		t.Fatal("a payload with a duplicate field parsed; encoding/json would have silently kept the last value")
	}
}

func TestStrictUnmarshalRejections(t *testing.T) {
	type target struct {
		A int `json:"a"`
		B int `json:"b"`
	}
	for _, tc := range []struct {
		name string
		json string
	}{
		{"duplicate key", `{"a":1,"a":2}`},
		{"duplicate key, different values", `{"a":1,"b":2,"a":3}`},
		{"unknown field", `{"a":1,"c":3}`},
		{"trailing content", `{"a":1} {"b":2}`},
		{"trailing garbage", `{"a":1}xyz`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out target
			if err := strictUnmarshal([]byte(tc.json), &out); err == nil {
				t.Fatalf("strictUnmarshal(%s) accepted the document", tc.json)
			}
		})
	}

	t.Run("same key in sibling objects is fine", func(t *testing.T) {
		var out struct {
			X struct {
				A int `json:"a"`
			} `json:"x"`
			Y struct {
				A int `json:"a"`
			} `json:"y"`
		}
		if err := strictUnmarshal([]byte(`{"x":{"a":1},"y":{"a":2}}`), &out); err != nil {
			t.Fatalf("rejected a legitimate document: %v", err)
		}
	})

	t.Run("duplicate nested key is caught", func(t *testing.T) {
		var out struct {
			X struct {
				A int `json:"a"`
			} `json:"x"`
		}
		if err := strictUnmarshal([]byte(`{"x":{"a":1,"a":2}}`), &out); err == nil {
			t.Fatal("a duplicate key inside a nested object was accepted")
		}
	})
}

func TestDeeplyNestedJSONIsRejected(t *testing.T) {
	deep := strings.Repeat(`{"a":`, 64) + "1" + strings.Repeat("}", 64)
	var out map[string]any
	if err := strictUnmarshal([]byte(deep), &out); err == nil {
		t.Fatal("deeply nested JSON was accepted")
	}
}

// --- Guardrail 3: bounds before allocation ---------------------------------

func TestOversizedInputIsRejectedBeforeParsing(t *testing.T) {
	huge := make([]byte, maxArmouredBytes+1)
	for i := range huge {
		huge[i] = 'A'
	}
	_, err := Parse(huge)
	if !errors.Is(err, ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("error does not name the limit: %v", err)
	}
}

func TestSegmentBoundsAreEnforced(t *testing.T) {
	body := func(h, p, s string) []byte {
		return []byte(armourBegin + "\n" + h + "." + p + "." + s + "\n" + armourEnd + "\n")
	}
	valid := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"Ed25519","typ":"qunerve-badge"}`))
	sig := strings.Repeat("A", signatureEncoded)

	for _, tc := range []struct {
		name string
		in   []byte
	}{
		{"oversized header", body(strings.Repeat("A", maxHeaderEncoded+1), "eyJhIjoxfQ", sig)},
		{"oversized payload", body(valid, strings.Repeat("A", maxPayloadEncoded+1), sig)},
		{"short signature", body(valid, "eyJhIjoxfQ", strings.Repeat("A", signatureEncoded-1))},
		{"long signature", body(valid, "eyJhIjoxfQ", strings.Repeat("A", signatureEncoded+1))},
		{"empty header", body("", "eyJhIjoxfQ", sig)},
		{"empty payload", body(valid, "", sig)},
		{"two segments", []byte(armourBegin + "\n" + valid + "." + sig + "\n" + armourEnd + "\n")},
		{"four segments", body(valid, "eyJhIjoxfQ.eyJhIjoxfQ", sig)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse(tc.in); !errors.Is(err, ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

// --- Header pinning ---------------------------------------------------------

// A verifier that took the algorithm from the token would let an attacker
// choose a weaker one — or "none" — by editing the header.
func TestUnexpectedAlgorithmOrTypeIsRejected(t *testing.T) {
	s := newSigner(t)
	sig := strings.Repeat("A", signatureEncoded)
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"version":1}`))

	for _, hdr := range []string{
		`{"alg":"none","typ":"qunerve-badge"}`,
		`{"alg":"HS256","typ":"qunerve-badge"}`,
		`{"alg":"Ed25519","typ":"jwt"}`,
	} {
		encoded := base64.RawURLEncoding.EncodeToString([]byte(hdr))
		in := []byte(armourBegin + "\n" + encoded + "." + payload + "." + sig + "\n" + armourEnd + "\n")
		if _, err := Parse(in); !errors.Is(err, ErrMalformed) {
			t.Errorf("header %s: err = %v, want ErrMalformed", hdr, err)
		}
	}
	_ = s
}

// --- Validity, kind, and name ----------------------------------------------

func TestExpiredAndNotYetValidAreRejected(t *testing.T) {
	s := newSigner(t)
	armoured := s.sign(t, validPayload())
	tok, err := Parse(armoured)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("expired", func(t *testing.T) {
		_, err := tok.Verify(s.pub, time.Now().Add(91*24*time.Hour))
		if !errors.Is(err, ErrExpired) {
			t.Fatalf("err = %v, want ErrExpired", err)
		}
		// An expired badge has a specific remedy; the message names it.
		if !strings.Contains(err.Error(), "badge reissue") {
			t.Errorf("error does not name the fix: %v", err)
		}
	})

	t.Run("not yet valid", func(t *testing.T) {
		if _, err := tok.Verify(s.pub, time.Now().Add(-2*time.Hour)); !errors.Is(err, ErrExpired) {
			t.Fatalf("err = %v, want ErrExpired", err)
		}
	})
}

func TestRequireKindAndName(t *testing.T) {
	s := newSigner(t)
	tok, err := Parse(s.sign(t, validPayload()))
	if err != nil {
		t.Fatal(err)
	}
	b, err := tok.Verify(s.pub, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	if err := b.RequireKind(layout.KindSidecar); err != nil {
		t.Errorf("RequireKind(sidecar): %v", err)
	}
	if err := b.RequireKind(layout.KindOperator); !errors.Is(err, ErrWrongKind) {
		t.Errorf("err = %v, want ErrWrongKind", err)
	}
	if err := b.RequireName("api"); err != nil {
		t.Errorf("RequireName(api): %v", err)
	}
	// A badge copied to another sidecar's filename verifies perfectly and is
	// caught here: the name is inside the signed payload.
	if err := b.RequireName("worker"); !errors.Is(err, ErrWrongName) {
		t.Errorf("err = %v, want ErrWrongName", err)
	}
}

func TestOperatorBadgeMayNotCarryPeeringIdentity(t *testing.T) {
	p := validPayload()
	p.Kind = layout.KindOperator
	p.PeeringCert = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
	p.PeeringKey = "-----BEGIN EC PRIVATE KEY-----\nx\n-----END EC PRIVATE KEY-----\n"

	if _, err := SigningInput(p); err == nil {
		t.Fatal("an operator badge carrying a peering identity was accepted")
	}
}

func TestHalfACertificatePairIsRejected(t *testing.T) {
	for _, tc := range []struct {
		name  string
		apply func(*Payload)
	}{
		{"client cert without key", func(p *Payload) { p.ClientCert = "x" }},
		{"client key without cert", func(p *Payload) { p.ClientKey = "x" }},
		{"peering cert without key", func(p *Payload) { p.PeeringCert = "x" }},
		{"peering key without cert", func(p *Payload) { p.PeeringKey = "x" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := validPayload()
			tc.apply(&p)
			if _, err := SigningInput(p); err == nil {
				t.Fatal("a half certificate pair was accepted")
			}
		})
	}
}

func TestMalformedArmourIsRejected(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"no delimiters", "just some text"},
		{"missing end", armourBegin + "\nabc.def.ghi\n"},
		{"missing begin", "abc.def.ghi\n" + armourEnd + "\n"},
		{"empty body", armourBegin + "\n" + armourEnd + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.in)); !errors.Is(err, ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

// --- The no-endpoint property ----------------------------------------------

// A badge names who, never where. This is the property that lets identities
// be issued before any deployment exists and survive one moving, so it is
// asserted structurally rather than trusted to review.
func TestPayloadCarriesNoEndpoint(t *testing.T) {
	allowed := map[string]bool{
		"version": true, "kind": true, "name": true, "credentials": true,
		"client_cert": true, "client_key": true,
		"peering_cert": true, "peering_key": true,
		"not_before": true, "not_after": true,
	}
	// Substrings that would indicate a field naming a location rather than an
	// actor. "peering_cert" is an identity, not an address, so the check is
	// over field names against this list — not a guess at intent.
	forbidden := []string{"url", "host", "port", "addr", "endpoint", "path", "domain", "deployment", "san", "server"}

	rt := reflect.TypeOf(Payload{})
	for i := range rt.NumField() {
		field := rt.Field(i)
		tag := strings.Split(field.Tag.Get("json"), ",")[0]
		if !allowed[tag] {
			t.Errorf("Payload has an unexpected field %q (%s). A badge carries identity only; "+
				"if this field names a place it must not be here, and if it names an actor add it to the allow-list "+
				"with a reason", tag, field.Name)
			continue
		}
		for _, bad := range forbidden {
			if strings.Contains(strings.ToLower(tag), bad) {
				t.Errorf("Payload field %q contains %q, which suggests an endpoint", tag, bad)
			}
		}
	}
}

func TestAssembleRejectsAMalformedSignature(t *testing.T) {
	input, err := SigningInput(validPayload())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Assemble(input, []byte("too short")); err == nil {
		t.Fatal("Assemble accepted a signature of the wrong length")
	}
}

func TestVerifyRejectsAMalformedVerifier(t *testing.T) {
	s := newSigner(t)
	tok, err := Parse(s.sign(t, validPayload()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tok.Verify(ed25519.PublicKey("short"), time.Now()); err == nil {
		t.Fatal("Verify accepted a malformed verifier")
	}
}

// Parse must not expose claims. A caller holding a Token has verified
// nothing, so unverified attacker-controlled values cannot be read by
// accident.
func TestTokenExposesNoClaimsBeforeVerification(t *testing.T) {
	rt := reflect.TypeOf(Token{})
	for i := range rt.NumField() {
		if rt.Field(i).IsExported() {
			t.Errorf("Token.%s is exported; unverified claims must not be reachable", rt.Field(i).Name)
		}
	}
	for i := range reflect.TypeOf(&Token{}).NumMethod() {
		m := reflect.TypeOf(&Token{}).Method(i)
		if m.Name != "Verify" {
			t.Errorf("Token has method %s; Verify must be the only way to reach claims", m.Name)
		}
	}
}

// Strict armour parsing (guardrail 2): only whitespace before/after the
// delimiters, exactly one BEGIN/END pair, and nothing but the token alphabet
// and line breaks inside the body.
func TestArmourStrictness(t *testing.T) {
	s := newSigner(t)
	armoured := string(s.sign(t, validPayload()))

	for _, tc := range []struct {
		name string
		in   string
	}{
		{
			"content before the opening delimiter",
			"garbage" + armoured,
		},
		{
			"content after the closing delimiter",
			armoured + "trailing garbage",
		},
		{
			"second badge concatenated after the first",
			armoured + armoured,
		},
		{
			"a second BEGIN delimiter inside the body",
			strings.Replace(armoured, "\n", "\n"+armourBegin+"\n", 1),
		},
		{
			"a second END delimiter inside the body",
			strings.Replace(armoured, "\n", "\n"+armourEnd+"\n", 1),
		},
		{
			"a space inside the token body",
			insertMidBody(armoured, ' '),
		},
		{
			"a tab inside the token body",
			insertMidBody(armoured, '\t'),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Parse([]byte(tc.in)); !errors.Is(err, ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

// Surrounding whitespace — the shape a text editor or `cat` would add — is
// the one thing that must still be accepted, so strictness does not become
// unusability.
func TestArmourToleratesOnlySurroundingWhitespace(t *testing.T) {
	s := newSigner(t)
	armoured := s.sign(t, validPayload())

	padded := "\n\n  " + string(armoured) + "\n\n"
	tok, err := Parse([]byte(padded))
	if err != nil {
		t.Fatalf("Parse rejected a badge with only leading/trailing whitespace: %v", err)
	}
	if _, err := tok.Verify(s.pub, time.Now()); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// insertMidBody places c in the middle of the encoded body, between the
// delimiter lines, so it lands inside what unarmour scans rather than in
// text already rejected by the prefix/suffix check.
func insertMidBody(armoured string, c byte) string {
	firstNL := strings.Index(armoured, "\n")
	lastDelim := strings.LastIndex(armoured, armourEnd)
	mid := firstNL + (lastDelim-firstNL)/2
	return armoured[:mid] + string(c) + armoured[mid:]
}
