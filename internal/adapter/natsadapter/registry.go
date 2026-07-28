package natsadapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/natsnames"
	"github.com/qunerve/qunerve/internal/ports"
)

// Endpoint registry: the peering bootstrap directory and topology hub, on
// a JetStream KV bucket. KV gives exactly the consistency the route table
// needs — per-key monotonic revisions and a watcher that replays the
// current snapshot before live deltas — so the route table's own
// revision-advance rule maps 1:1 onto KV semantics.
const routesBucketName = natsnames.RoutesBucketName

// registryEntry is the JSON value stored per key. The key carries service
// and instance; the value carries where to dial and the endpoint
// generation.
type registryEntry struct {
	NodeID     string `json:"node_id"`
	Address    string `json:"address"`
	Generation uint64 `json:"generation"`
}

// EndpointRegistry returns the peering endpoint registry backed by this
// connection. Call after Connect. It opens the already-provisioned
// qunerve-routes bucket; it never creates or updates it —
// ProvisionRoutesBucket, called only from the broker bootstrap path, does
// that.
func (n *NatsAdapter) EndpointRegistry(ctx context.Context) (ports.EndpointRegistry, error) {
	kv, err := n.js.KeyValue(ctx, routesBucketName)
	if err != nil {
		return nil, fmt.Errorf("open %s bucket: %w — start the managed broker first (`qunerve broker start`)", routesBucketName, err)
	}
	return &endpointRegistry{kv: kv}, nil
}

// ProvisionRoutesBucket creates the qunerve-routes bucket if absent, or
// verifies an exact match against an existing one — never updating a
// mismatched existing resource in place. It requires an operator/
// bootstrap credential with stream-management permissions and is called
// once per deployment by internal/broker.Bootstrap, not from ordinary
// runtime startup.
func (n *NatsAdapter) ProvisionRoutesBucket(ctx context.Context, opts ProvisionOptions) error {
	if err := verifyOrCreateKeyValue(ctx, n.js, jetstream.KeyValueConfig{
		Bucket:   routesBucketName,
		Storage:  opts.Storage,
		Replicas: opts.Replicas,
	}); err != nil {
		return fmt.Errorf("provision %s bucket (replicas=%d): %w", routesBucketName, opts.Replicas, err)
	}
	return nil
}

type endpointRegistry struct {
	kv jetstream.KeyValue
}

var _ ports.EndpointRegistry = (*endpointRegistry)(nil)

func (r *endpointRegistry) Announce(ctx context.Context, ep ports.PeerEndpoint) error {
	value, err := json.Marshal(registryEntry{
		NodeID:     ep.NodeID,
		Address:    ep.Address,
		Generation: ep.Generation,
	})
	if err != nil {
		return fmt.Errorf("encode endpoint: %w", err)
	}
	if _, err := r.kv.Put(ctx, routeKey(ep.ServiceName, ep.InstanceID), value); err != nil {
		return transportErr("announce "+ep.ServiceName, err)
	}
	return nil
}

func (r *endpointRegistry) Retract(ctx context.Context, serviceName, instanceID string) error {
	err := r.kv.Delete(ctx, routeKey(serviceName, instanceID))
	if err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
		return transportErr("retract "+serviceName, err)
	}
	return nil
}

// Watch streams the current snapshot, then live deltas. KV watchers deliver
// per-key updates in revision order and tombstone deletions, which is
// exactly the contract ports.EndpointRegistry promises.
func (r *endpointRegistry) Watch(ctx context.Context, handler func(ports.EndpointEvent)) (ports.Subscription, error) {
	watcher, err := r.kv.WatchAll(ctx)
	if err != nil {
		return nil, transportErr("watch routes", err)
	}

	go func() {
		for update := range watcher.Updates() {
			if update == nil {
				continue // nil marks the snapshot/delta boundary
			}
			ev, err := toEndpointEvent(update)
			if err != nil {
				continue // a malformed entry must not wedge the watcher
			}
			handler(ev)
		}
	}()
	return subscription{stop: func() { watcher.Stop() }}, nil //nolint:errcheck
}

func toEndpointEvent(update jetstream.KeyValueEntry) (ports.EndpointEvent, error) {
	serviceName, instanceID, err := splitRouteKey(update.Key())
	if err != nil {
		return ports.EndpointEvent{}, err
	}
	ev := ports.EndpointEvent{Endpoint: ports.PeerEndpoint{
		ServiceName: serviceName,
		InstanceID:  instanceID,
		Revision:    update.Revision(),
	}}
	if update.Operation() != jetstream.KeyValuePut {
		ev.Deleted = true
		return ev, nil
	}
	var entry registryEntry
	if err := json.Unmarshal(update.Value(), &entry); err != nil {
		return ports.EndpointEvent{}, fmt.Errorf("decode endpoint %s: %w", update.Key(), err)
	}
	ev.Endpoint.NodeID = entry.NodeID
	ev.Endpoint.Address = entry.Address
	ev.Endpoint.Generation = entry.Generation
	return ev, nil
}

// routeKey maps (service, instance) onto a KV key. Service names match
// [a-z0-9-]+ and instance IDs are hex with '-', so '.' is a safe separator.
func routeKey(serviceName, instanceID string) string {
	return serviceName + "." + instanceID
}

func splitRouteKey(key string) (serviceName, instanceID string, err error) {
	service, instance, ok := strings.Cut(key, ".")
	if !ok || service == "" || instance == "" {
		return "", "", fmt.Errorf("malformed route key %q", key)
	}
	return service, instance, nil
}
