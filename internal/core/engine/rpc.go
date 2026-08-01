package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"github.com/qunerve/qunerve/internal/ports"
)

// Reserved metadata keys form the engine's wire protocol on top of
// BrokerMessage metadata. They are stripped before metadata reaches
// application code. Keys are lowercase: metadata is case-insensitive across
// the wire (see the NATS adapter, internal/adapter/natsadapter).
const (
	metaMethod      = "qunerve-method"
	metaError       = "qunerve-error"
	metaUnavailable = "qunerve-unavailable"
	metaDenied      = "qunerve-denied"
)

// Invoke performs a synchronous request against a registered service.
// Returns ports.ErrNoResponder when no instance is registered, a
// *HandlerError when the callee handler failed, and the reply payload and
// metadata otherwise.
func (e *engineImpl) Invoke(ctx context.Context, serviceName, method string, payload []byte, metadata map[string]string) ([]byte, map[string]string, error) {
	if err := ValidServiceName(serviceName); err != nil {
		return nil, nil, err
	}

	meta := make(map[string]string, len(metadata)+1)
	for k, v := range metadata {
		meta[k] = v
	}
	meta[metaMethod] = method

	reply, err := e.broker.Request(ctx, serviceName, &ports.BrokerMessage{
		Payload:  payload,
		Metadata: meta,
	})
	if err != nil {
		return nil, nil, err
	}

	replyMeta := reply.Metadata
	if replyMeta[metaDenied] != "" {
		return nil, nil, ErrAdmissionDenied
	}
	if replyMeta[metaUnavailable] != "" {
		return nil, nil, ports.ErrNoResponder
	}
	if msg := replyMeta[metaError]; msg != "" {
		return nil, nil, &HandlerError{Message: msg}
	}
	return reply.Payload, stripReserved(replyMeta), nil
}

// Invocation is a single incoming request dispatched to the application.
type Invocation struct {
	// ID correlates this delivery with the application's result. It is
	// generated here, by the callee, and is not the caller's own identifier:
	// it keys a map of in-flight deliveries, so accepting a value the caller
	// chose would let one caller collide with another's invocation.
	ID string
	// CallerInvocationID is the identifier the calling sidecar assigned,
	// stable across every routing path and the value a caller assertion
	// binds. Empty for a call that arrived without one.
	CallerInvocationID string
	ServiceName        string
	Method             string
	Payload            []byte
	Metadata           map[string]string
	// Caller is the runtime's verified statement of who issued this
	// invocation. Its zero value — unverified, unnamed — is what a
	// deployment admitting unasserted calls delivers.
	Caller CallerIdentity
}

// InvocationReply is the application's answer to an Invocation. A non-empty
// Err marks a handler failure, surfaced to the caller as such.
type InvocationReply struct {
	Payload  []byte
	Metadata map[string]string
	Err      string
}

// ServeSession is one registered service instance: the callee side of the
// long-lived Serve stream. Incoming invocations arrive on Invocations();
// each must be answered via Complete with its invocation ID. Close tears
// down the registration; in-flight invocations fail back to their callers
// as unavailable.
type ServeSession struct {
	serviceName string
	sub         ports.Subscription
	invocations chan Invocation
	onClose     func()        // deregisters from the local registry
	gate        AdmissionGate // copied from engineImpl at Register time:
	// deliver has no reference back to the engineImpl that constructed it.

	// maxReply bounds an application's result payload; zero leaves it
	// unbounded. Copied from the engine at Register time for the same
	// reason gate is: the session holds no reference back to its engine.
	maxReply int64

	// callerVerifier and callerRequired govern inbound caller assertions,
	// copied from the engine at Register time alongside gate.
	callerVerifier CallerVerifier
	callerRequired bool

	mu      sync.Mutex
	pending map[string]chan InvocationReply
	closed  bool
}

// Register subscribes this sidecar as an instance of serviceName. The queue
// group equals the service name, so replicas load-balance automatically.
// Registration is dynamic — there is no static service registry.
func (e *engineImpl) Register(ctx context.Context, serviceName string) (*ServeSession, error) {
	if err := ValidServiceName(serviceName); err != nil {
		return nil, err
	}

	s := &ServeSession{
		serviceName:    serviceName,
		invocations:    make(chan Invocation),
		pending:        make(map[string]chan InvocationReply),
		gate:           e.gate,
		maxReply:       e.maxReplyBytes,
		callerVerifier: e.callerVerifier,
		callerRequired: e.callerRequired,
	}

	sub, err := e.broker.Respond(ctx, serviceName, serviceName, s.dispatch)
	if err != nil {
		return nil, fmt.Errorf("register service %q: %w", serviceName, err)
	}
	s.sub = sub

	// Mirror the registration locally so DispatchLocal can reach this
	// instance without the broker.
	e.local.add(serviceName, s)
	s.onClose = func() {
		e.local.remove(serviceName, s)
		if e.observer != nil {
			e.observer.ServiceDeregistered(serviceName)
		}
	}
	if e.observer != nil {
		e.observer.ServiceRegistered(serviceName)
	}
	return s, nil
}

// Invocations streams incoming requests until the session is closed.
func (s *ServeSession) Invocations() <-chan Invocation { return s.invocations }

// Complete delivers the application's result for the given invocation ID.
//
// An oversized reply is refused here rather than at the caller: the reply
// crosses the same transports as the request, and reporting the failure to
// the application that produced it names a size that application can act
// on.
func (s *ServeSession) Complete(id string, reply InvocationReply) error {
	if s.maxReply > 0 && int64(len(reply.Payload)) > s.maxReply {
		return fmt.Errorf("%w: reply is %d bytes, limit is %d",
			ports.ErrTooLarge, len(reply.Payload), s.maxReply)
	}
	s.mu.Lock()
	ch, ok := s.pending[id]
	delete(s.pending, id)
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: unknown invocation id %q", ErrInvalidArgument, id)
	}
	ch <- reply
	return nil
}

// Close deregisters the service. Blocked dispatches fail back to callers as
// unavailable.
func (s *ServeSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	for id, ch := range s.pending {
		close(ch)
		delete(s.pending, id)
	}
	s.mu.Unlock()

	if s.onClose != nil {
		s.onClose()
	}
	err := s.sub.Unsubscribe()
	close(s.invocations)
	return err
}

// errSessionClosed reports a delivery attempt against a session that closed
// before or while the invocation was in flight.
var errSessionClosed = errors.New("serve session closed")

// dispatch runs inside the adapter's delivery callback: it delegates to
// deliver and encodes the outcome onto the reply message's metadata, the
// broker path's wire protocol.
//
// Metadata is passed through with its reserved keys intact. deliver strips
// them once it has consumed the caller assertion among them; stripping here
// would destroy that assertion before anything could check it, and would
// leave the two transports stripping at different depths.
//
// A refused caller and a denied one share the broker's denial signal: the
// calling application observes a permission failure either way, and adding a
// second wire key to distinguish two outcomes it cannot act on differently
// would buy nothing.
func (s *ServeSession) dispatch(req *ports.BrokerMessage) (*ports.BrokerMessage, error) {
	reply, err := s.deliver(context.Background(), req.Metadata[metaMethod], req.Payload, req.Metadata, nil)
	if err != nil {
		if errors.Is(err, ErrAdmissionDenied) || errors.Is(err, ErrCallerUnverified) {
			return deniedReply(), nil
		}
		return unavailableReply(), nil
	}

	meta := make(map[string]string, len(reply.Metadata)+1)
	for k, v := range reply.Metadata {
		meta[k] = v
	}
	if reply.Err != "" {
		meta[metaError] = reply.Err
	}
	return &ports.BrokerMessage{Payload: reply.Payload, Metadata: meta}, nil
}

// deliver is the transport-neutral core of the callee side: it establishes
// the caller, assigns an invocation ID, hands the invocation to the
// application, and blocks until the result arrives, the session closes
// (errSessionClosed), or ctx is done (ctx.Err()). On ctx expiry after handoff
// the pending entry is left in place so a late Complete from the application
// stays valid — the buffered reply channel absorbs it, mirroring the broker
// path's behavior.
//
// metadata arrives with its reserved keys intact and is stripped here, once
// the assertion among them has been consumed. Both gating decisions — who is
// calling, then what that caller may do — are made at this single point, so
// neither can differ between the transports that funnel through it.
func (s *ServeSession) deliver(ctx context.Context, method string, payload []byte, metadata map[string]string, peer *PeerCall) (InvocationReply, error) {
	caller, err := s.verifyCaller(method, payload, metadata, peer)
	if err != nil {
		return InvocationReply{}, err
	}
	// Exposed only alongside a verified caller. The value arrives in
	// metadata a caller controls, so surfacing it beside an unverified
	// identity would hand the application an identifier that looks
	// authoritative and is not.
	var callerInvocationID string
	if caller.Verified {
		callerInvocationID = reservedValue(metadata, MetaInvocation)
	}
	metadata = stripReserved(metadata)

	if s.gate != nil {
		if err := s.gate.Allow(ctx, AdmissionRequest{
			ServiceName: s.serviceName,
			Method:      method,
			Metadata:    metadata,
		}); err != nil {
			// The gate itself is responsible for wrapping ErrAdmissionDenied
			// when it rejects (per the sentinel's own doc): propagated as-is,
			// not re-wrapped here, so a non-denial failure (e.g. the gate's
			// own dependency erroring) stays distinguishable from a policy
			// rejection instead of being folded into one indistinguishable
			// "denied" outcome.
			return InvocationReply{}, err
		}
	}

	id := newInvocationID()
	ch := make(chan InvocationReply, 1)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return InvocationReply{}, errSessionClosed
	}
	s.pending[id] = ch
	s.mu.Unlock()

	inv := Invocation{
		ID:                 id,
		CallerInvocationID: callerInvocationID,
		ServiceName:        s.serviceName,
		Method:             method,
		Payload:            payload,
		Metadata:           metadata,
		Caller:             caller,
	}

	// Hand off to the application. Close drains pending and closes ch, so a
	// session shutting down before the handoff lands here too.
	select {
	case s.invocations <- inv:
	case <-ch:
		return InvocationReply{}, errSessionClosed
	case <-ctx.Done():
		// The application never saw the invocation; forget it entirely.
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
		return InvocationReply{}, ctx.Err()
	}

	select {
	case reply, ok := <-ch:
		if !ok {
			// Session closed with the invocation in flight.
			return InvocationReply{}, errSessionClosed
		}
		return reply, nil
	case <-ctx.Done():
		return InvocationReply{}, ctx.Err()
	}
}

func newInvocationID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand unavailable: %v", err)) // effectively impossible
	}
	return hex.EncodeToString(b[:])
}

// stripReserved removes every runtime-owned key, in any casing. Casing is
// not assumed because metadata keys are case-insensitive across the wire and
// a remote sidecar chooses the casing it sends: an exact-match strip would
// let "QUNERVE-CALLER" reach application code as though it were the
// application's own metadata.
func stripReserved(meta map[string]string) map[string]string {
	var out map[string]string
	for k, v := range meta {
		if reservedKey(k) {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[k] = v
	}
	return out
}
