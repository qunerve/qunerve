package engine

import (
	"errors"
	"fmt"
	"strings"
)

// Reserved metadata keys carrying caller identity. They are exported because
// their producers and consumers sit on opposite sides of this package: the
// entry points that receive a call declare the caller's service name, and the
// decorator that signs writes the assertion and the invocation ID it binds.
// All three are stripped before metadata reaches application code, and none
// is ever accepted from application input.
const (
	// MetaCaller carries the calling sidecar's signed assertion.
	MetaCaller = "qunerve-caller"
	// MetaInvocation carries the caller-assigned invocation ID that
	// assertion binds. It is distinct from the identifier the callee
	// generates to correlate its own delivery.
	MetaInvocation = "qunerve-invocation"
	// MetaCallerService carries the calling application's declared service
	// name from the entry point that received the call to the decorator that
	// signs it. It does not cross a transport: signing folds it into the
	// assertion and removes it.
	MetaCallerService = "qunerve-caller-service"
)

// DeclareCaller returns metadata carrying service as the calling
// application's declared name, for the signing decorator to fold into its
// assertion.
//
// Every entry point that accepts an invocation from an application calls
// this. It drops every reserved key the application supplied, in any casing,
// and then writes the declaration itself: an application must not be able to
// influence what is asserted on its behalf.
//
// Casing matters because metadata keys are case-insensitive across the wire.
// A key differing only in case survives an exact-match check here and then
// collides with the runtime's own after the broker normalizes both to
// lowercase, leaving which value arrives to map iteration order. An
// application supplying an empty "QUNERVE-CALLER" could otherwise erase a
// valid assertion and have its call delivered as unattributed.
//
// The input map is not modified — an entry point's caller may still hold it.
func DeclareCaller(metadata map[string]string, service string) map[string]string {
	out := make(map[string]string, len(metadata)+1)
	for k, v := range metadata {
		if reservedKey(k) {
			continue
		}
		out[k] = v
	}
	if service != "" {
		out[MetaCallerService] = service
	}
	return out
}

// reservedKey reports whether key names a runtime-owned metadata key,
// comparing case-insensitively for the reason DeclareCaller documents.
func reservedKey(key string) bool {
	switch strings.ToLower(key) {
	case metaMethod, metaError, metaUnavailable, metaDenied,
		MetaCaller, MetaInvocation, MetaCallerService:
		return true
	}
	return false
}

// reservedValue reads a reserved key from inbound metadata, matching the
// casing rules the rest of this package applies to reserved keys.
//
// Reading exactly would make a present value invisible in any casing but the
// canonical one. On the direct peer path metadata crosses unchanged, so the
// sending sidecar chooses the casing: an assertion sent as "QUNERVE-CALLER"
// would read as no assertion at all and be admitted as unasserted, when a
// present assertion must be checked and refused if it does not verify.
//
// The canonical spelling wins whenever it is present, which is what the
// runtime itself always writes. Only when it is absent does the fallback scan
// run, and a message carrying several spellings of one key then resolves to
// an arbitrary one. That is harmless here: every such spelling came from the
// caller, and picking the wrong one can only fail verification, never produce
// an identity the caller was not entitled to.
//
// key must already be lowercase; every reserved key constant is.
func reservedValue(metadata map[string]string, key string) string {
	v, _ := reservedLookup(metadata, key)
	return v
}

// reservedLookup is reservedValue's presence-reporting form, for the one
// caller that must tell a key carrying an empty value from a key that is not
// there at all: the first is a statement that failed to be made, the second
// is a caller that made none, and the two are admitted differently.
func reservedLookup(metadata map[string]string, key string) (string, bool) {
	if v, ok := metadata[key]; ok {
		return v, true
	}
	for k, v := range metadata {
		if strings.ToLower(k) == key {
			return v, true
		}
	}
	return "", false
}

// CallerIdentity is the runtime's own statement of who issued an invocation,
// delivered to the application as a field of its own rather than as
// metadata. An application cannot construct one: metadata it writes is
// stripped before delivery, and this field is populated only by verification.
//
// NodeID is bound to the calling sidecar's identity certificate. ServiceName
// is the name that sidecar asserted on its caller's behalf, which is only as
// strong as the trust placed in its local socket — several applications may
// share one sidecar. Verified is false only where the deployment admits
// unasserted calls, and both names are then empty.
type CallerIdentity struct {
	NodeID      string
	ServiceName string
	Verified    bool
}

// CallerCall is the invocation an assertion must be bound to, as the callee
// sees it. A verifier reconstructs it from what it is actually delivering,
// so an assertion built for any other call fails to match.
type CallerCall struct {
	InvocationID  string
	CalleeService string
	Method        string
	Payload       []byte
}

// CallerVerifier checks a caller assertion and reports the identity it
// establishes. peerNodeID is the identity the transport established for this
// call, or empty where the transport establishes none; a verifier that is
// given one must reject an assertion naming a different node.
//
// Defined here rather than imported from the package that implements it, for
// the reason AdmissionGate is: this package states what it needs from a
// collaborator and stays independent of the cryptographic machinery
// satisfying it.
type CallerVerifier interface {
	Verify(assertion string, call CallerCall, peerNodeID string) (CallerIdentity, error)
}

// ErrCallerUnverified reports an invocation refused because its caller could
// not be established: an assertion that is present and bad, or absent where
// the deployment requires one. It is distinct from ErrAdmissionDenied — one
// is a statement about who is calling, the other about what that caller may
// do — though both reach the calling application as a permission failure.
var ErrCallerUnverified = errors.New("caller identity not verified")

// WithCallerVerification installs caller-assertion verification on every
// inbound invocation. required decides how an absent assertion is treated:
// admitted with an unverified identity when false, refused when true. An
// assertion that is present and invalid is always refused, in both modes —
// tolerating absence covers a caller that predates the capability, not one
// whose statement failed to check out.
//
// Without this option the engine performs no verification and delivers an
// unverified identity, which is the shape a runtime with no identity
// material has.
func WithCallerVerification(v CallerVerifier, required bool) Option {
	return func(e *engineImpl) {
		e.callerVerifier = v
		e.callerRequired = required
	}
}

// verifyCaller establishes the caller for one inbound invocation from the
// reserved metadata it arrived with.
//
// peer carries what the transport itself established, or is nil for a source
// that establishes nothing. Its InvocationID is the peering request's own
// copy of the ID: a peer may send one value in the request and bind another
// in its assertion, and delivering either while the rest of the system
// correlates on the other is a mismatch worth refusing outright.
func (s *ServeSession) verifyCaller(method string, payload []byte, metadata map[string]string, peer *PeerCall) (CallerIdentity, error) {
	// Presence is the key, not its value. A key carrying an empty value is a
	// statement that failed to be made, not a caller that made none, and
	// permissive mode tolerates only genuine absence — so an empty one is
	// carried into verification below and refused there.
	assertion, present := reservedLookup(metadata, MetaCaller)
	if !present {
		if s.callerRequired {
			return CallerIdentity{}, fmt.Errorf("%w: no caller assertion", ErrCallerUnverified)
		}
		return CallerIdentity{}, nil
	}
	if s.callerVerifier == nil {
		// An assertion arrived at a runtime that cannot check it. Admitting
		// it unverified would be indistinguishable, to the application, from
		// a caller that sent none — but this one made a statement, and
		// silently discarding it is how an unverifiable claim ends up
		// treated as an absent one.
		return CallerIdentity{}, fmt.Errorf("%w: assertion present but this runtime has no verifier", ErrCallerUnverified)
	}

	invocationID := reservedValue(metadata, MetaInvocation)
	var peerNodeID string
	if peer != nil {
		if peer.InvocationID != invocationID {
			return CallerIdentity{}, fmt.Errorf("%w: request names invocation %q, assertion travels with %q",
				ErrCallerUnverified, peer.InvocationID, invocationID)
		}
		peerNodeID = peer.NodeID
	}

	identity, err := s.callerVerifier.Verify(assertion, CallerCall{
		InvocationID:  invocationID,
		CalleeService: s.serviceName,
		Method:        method,
		Payload:       payload,
	}, peerNodeID)
	if err != nil {
		return CallerIdentity{}, fmt.Errorf("%w: %v", ErrCallerUnverified, err)
	}
	identity.Verified = true
	return identity, nil
}

// PeerCall is what a delivering transport established about an inbound call
// on its own, beside the assertion the call carries. A nil *PeerCall is a
// source that establishes nothing, as a message broker does.
//
// A non-nil value is checked in full, including empty fields: a peer that
// names no invocation is not a peer that agrees with the assertion, and
// treating a missing value as "nothing to compare" would let a peer opt out
// of the comparison by omitting it.
type PeerCall struct {
	// NodeID is the identity in the certificate presented on this call's own
	// connection. Empty on a connection carrying no certificate.
	NodeID string
	// InvocationID is the invocation the peering request itself names.
	InvocationID string
}
