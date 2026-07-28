package ports

import "context"

// Peering ports: direct sidecar-to-sidecar data-plane routing, bypassing
// the broker when a route exists. The engine and composition root depend
// on these interfaces; the concrete peering runtime lives in
// internal/peering and the registry implementation in
// internal/adapter/natsadapter, keeping gRPC and NATS client imports out
// of the core.

// PeerRouter is the driven port consulted for a direct data-plane route
// before falling back to the broker. It encodes the at-most-once commit
// point in its signature:
//
//   - attempted == false: the request never started toward a peer (no
//     route, session in backoff or draining, stream not acquired). The
//     caller may fall back to the broker path.
//   - attempted == true: the invocation was committed to the direct path.
//     The result — success or error — is final; it must never be resent
//     through the broker or anywhere else.
//
// InvokeDirect returns (reply payload, reply metadata, attempted, error).
type PeerRouter interface {
	InvokeDirect(ctx context.Context, serviceName, method string, payload []byte, metadata map[string]string) ([]byte, map[string]string, bool, error)
}

// RegistrationObserver is notified when a service instance registers or
// deregisters in this process. The peering announcer implements it to
// mirror local registrations into the endpoint registry, so a peer
// elsewhere in the fleet can discover this instance without the broker
// being involved.
type RegistrationObserver interface {
	ServiceRegistered(serviceName string)
	ServiceDeregistered(serviceName string)
}

// PeerEndpoint is one service instance's registry entry: where its
// sidecar's peering listener can be dialed.
type PeerEndpoint struct {
	ServiceName string
	// InstanceID identifies the exact process incarnation; route-table
	// operations match on it, never on address — an instance can restart
	// on a new address, and matching on the identifier rather than the
	// address is what lets the route table tell "the same instance moved"
	// apart from "a different instance now occupies this address."
	InstanceID string
	NodeID     string
	Address    string
	// Generation increases monotonically each time the instance's endpoint
	// changes; events for an older generation are discarded.
	Generation uint64
	// Revision is the registry's monotonic revision for this entry; a
	// snapshot or event is applied only if it advances the locally stored
	// revision, so an out-of-order delivery can never overwrite a newer
	// value with a stale one.
	Revision uint64
}

// EndpointEvent is one registry change delivered by Watch. Deleted marks a
// retraction; Endpoint.Revision still advances monotonically.
type EndpointEvent struct {
	Endpoint PeerEndpoint
	Deleted  bool
}

// EndpointRegistry is the peering bootstrap directory and topology feed:
// sidecars announce their local services, and Watch delivers the current
// snapshot followed by live deltas, revision-ordered, so a newly-started
// sidecar learns the fleet's current routes without waiting to observe
// every historical change.
type EndpointRegistry interface {
	// Announce upserts this sidecar's entry for a locally hosted service.
	Announce(ctx context.Context, ep PeerEndpoint) error

	// Retract removes the entry for a service instance that stopped serving.
	Retract(ctx context.Context, serviceName, instanceID string) error

	// Watch streams the full current topology, then deltas, to handler.
	// Delivery per key is revision-ordered.
	Watch(ctx context.Context, handler func(EndpointEvent)) (Subscription, error)
}
