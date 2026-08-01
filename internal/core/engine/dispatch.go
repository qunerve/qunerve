package engine

import (
	"context"
	"errors"
	"sync"

	"github.com/qunerve/qunerve/internal/ports"
)

// localRegistry tracks the ServeSessions registered in this process, by
// service name. Multiple local instances of one service are legal (several
// applications may share a sidecar); selection rotates round-robin,
// matching the broker's queue-group behavior.
type localRegistry struct {
	mu       sync.Mutex
	sessions map[string][]*ServeSession
	next     map[string]int
}

func newLocalRegistry() localRegistry {
	return localRegistry{
		sessions: map[string][]*ServeSession{},
		next:     map[string]int{},
	}
}

func (r *localRegistry) add(serviceName string, s *ServeSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sessions[serviceName] = append(r.sessions[serviceName], s)
}

func (r *localRegistry) remove(serviceName string, s *ServeSession) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.sessions[serviceName]
	for i, cur := range list {
		if cur == s {
			r.sessions[serviceName] = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(r.sessions[serviceName]) == 0 {
		delete(r.sessions, serviceName)
		delete(r.next, serviceName)
	}
}

// pick returns the next session for serviceName round-robin, or nil when
// none is registered.
func (r *localRegistry) pick(serviceName string) *ServeSession {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.sessions[serviceName]
	if len(list) == 0 {
		return nil
	}
	s := list[r.next[serviceName]%len(list)]
	r.next[serviceName]++
	return s
}

// DispatchLocal is the transport-neutral path from any delivery source to
// a service registered in this process. It delivers one request to a
// locally registered instance of serviceName and returns its reply — the
// path the peering server uses for requests arriving from remote sidecars,
// while the broker responder shares the same ServeSession delivery core,
// so callee semantics cannot drift between transports.
//
// Error mapping mirrors Invoke: ports.ErrNoResponder when no local instance
// is registered (or it closed before accepting the invocation), a
// *HandlerError when the application handler failed, and ctx.Err() when the
// caller gave up first.
//
// peer is what the delivering transport established about the call on its
// own, or nil for a source that establishes nothing. It is checked in full
// against the caller assertion travelling in metadata.
func (e *engineImpl) DispatchLocal(ctx context.Context, serviceName, method string, payload []byte, metadata map[string]string, peer *PeerCall) ([]byte, map[string]string, error) {
	if err := ValidServiceName(serviceName); err != nil {
		return nil, nil, err
	}

	s := e.local.pick(serviceName)
	if s == nil {
		return nil, nil, ports.ErrNoResponder
	}

	reply, err := s.deliver(ctx, method, payload, metadata, peer)
	switch {
	case errors.Is(err, errSessionClosed):
		return nil, nil, ports.ErrNoResponder
	case err != nil:
		return nil, nil, err
	case reply.Err != "":
		return nil, nil, &HandlerError{Message: reply.Err}
	}
	return reply.Payload, reply.Metadata, nil
}
