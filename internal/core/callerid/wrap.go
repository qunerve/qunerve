package callerid

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/qunerve/qunerve/internal/core/engine"
)

// WrapEngine signs every outbound invocation with this sidecar's identity.
//
// It must be wrapped outside peering.WrapEngine. Direct peer routing answers
// Invoke before delegating inward, so signing layered any further in would
// reach broker calls only: the same logical call would carry identity when no
// peer route existed and none when one did. An attribution mechanism that
// comes and goes with routing is worse than none, because callers assume it
// is always there.
//
// It also assigns the invocation ID, before any routing decision, so that one
// identifier is what the assertion binds and what every path carries.
func WrapEngine(inner engine.Engine, signer *Signer) engine.Engine {
	return &signingEngine{Engine: inner, signer: signer, now: time.Now, newID: newInvocationID}
}

type signingEngine struct {
	engine.Engine
	signer *Signer
	now    func() time.Time
	newID  func() string
}

// Invoke assigns the invocation ID, signs the call, and passes both to the
// inner engine as reserved metadata.
//
// The caller's declared service name arrives in reserved metadata from the
// entry point that received the call and leaves in the assertion: it is
// folded into what is signed and removed here, so it never travels as a
// separate, unbound claim a callee might read instead.
func (e *signingEngine) Invoke(ctx context.Context, serviceName, method string, payload []byte, metadata map[string]string) ([]byte, map[string]string, error) {
	invocationID := e.newID()

	meta := make(map[string]string, len(metadata)+2)
	for k, v := range metadata {
		meta[k] = v
	}
	callerService := meta[engine.MetaCallerService]
	delete(meta, engine.MetaCallerService)

	assertion, err := e.signer.Sign(Call{
		InvocationID:  invocationID,
		CallerService: callerService,
		CalleeService: serviceName,
		Method:        method,
		Payload:       payload,
	}, e.now())
	if err != nil {
		return nil, nil, err
	}
	meta[engine.MetaCaller] = assertion
	meta[engine.MetaInvocation] = invocationID

	return e.Engine.Invoke(ctx, serviceName, method, payload, meta)
}

// Verifier satisfies engine.CallerVerifier, translating between the engine's
// own description of an inbound call and this package's.
type engineVerifier struct{ v *Verifier }

// EngineVerifier adapts a Verifier to the contract the engine states for a
// caller verifier.
func EngineVerifier(v *Verifier) engine.CallerVerifier { return &engineVerifier{v: v} }

func (e *engineVerifier) Verify(assertion string, call engine.CallerCall, peerNodeID string) (engine.CallerIdentity, error) {
	identity, err := e.v.Verify(assertion, Call{
		InvocationID:  call.InvocationID,
		CalleeService: call.CalleeService,
		Method:        call.Method,
		Payload:       call.Payload,
	}, peerNodeID, time.Now())
	if err != nil {
		return engine.CallerIdentity{}, err
	}
	return engine.CallerIdentity{NodeID: identity.NodeID, ServiceName: identity.ServiceName}, nil
}

// newInvocationID assigns the identifier one invocation carries end to end.
func newInvocationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand unavailable: %v", err)) // effectively impossible
	}
	return hex.EncodeToString(b[:])
}
