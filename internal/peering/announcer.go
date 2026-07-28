package peering

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"sync"
	"time"

	"github.com/qunerve/qunerve/internal/ports"
)

// announcer mirrors this process's service registrations into the endpoint
// registry: it implements ports.RegistrationObserver so the engine notifies
// it on every Register/Close.
//
// One registry entry exists per (service, process incarnation): several
// local registrations of the same service share the sidecar's single
// peering listener, so the announcer reference-counts and announces on
// 0→1, retracts on 1→0. Remote fan-in across the local instances is the
// engine's local round-robin.
type announcer struct {
	log      *slog.Logger
	registry ports.EndpointRegistry
	nodeID   string
	address  string // advertised peering listener address
	// instanceID is unique per process incarnation, so a restarted sidecar
	// never aliases its predecessor's entries.
	instanceID string

	mu     sync.Mutex
	counts map[string]int
}

var _ ports.RegistrationObserver = (*announcer)(nil)

func newAnnouncer(registry ports.EndpointRegistry, nodeID, address string, log *slog.Logger) *announcer {
	return &announcer{
		log:        log,
		registry:   registry,
		nodeID:     nodeID,
		address:    address,
		instanceID: nodeID + "-" + newIncarnationID(),
		counts:     map[string]int{},
	}
}

func (a *announcer) ServiceRegistered(serviceName string) {
	a.mu.Lock()
	a.counts[serviceName]++
	first := a.counts[serviceName] == 1
	a.mu.Unlock()
	if !first {
		return
	}
	ep := ports.PeerEndpoint{
		ServiceName: serviceName,
		InstanceID:  a.instanceID,
		NodeID:      a.nodeID,
		Address:     a.address,
		// The endpoint generation advances with wall time: strictly
		// increasing across re-announces of the same incarnation and,
		// in practice, across incarnations.
		Generation: uint64(time.Now().UnixNano()),
	}
	if err := a.registry.Announce(context.Background(), ep); err != nil {
		a.log.Warn("peering: endpoint announce failed", "service", serviceName, "err", err)
	}
}

func (a *announcer) ServiceDeregistered(serviceName string) {
	a.mu.Lock()
	if a.counts[serviceName] > 0 {
		a.counts[serviceName]--
	}
	last := a.counts[serviceName] == 0
	if last {
		delete(a.counts, serviceName)
	}
	a.mu.Unlock()
	if !last {
		return
	}
	if err := a.registry.Retract(context.Background(), serviceName, a.instanceID); err != nil {
		a.log.Warn("peering: endpoint retract failed", "service", serviceName, "err", err)
	}
}

// retractAll withdraws every announced service — the shutdown path.
func (a *announcer) retractAll(ctx context.Context) {
	a.mu.Lock()
	services := make([]string, 0, len(a.counts))
	for svc := range a.counts {
		services = append(services, svc)
	}
	a.counts = map[string]int{}
	a.mu.Unlock()
	for _, svc := range services {
		if err := a.registry.Retract(ctx, svc, a.instanceID); err != nil {
			a.log.Warn("peering: endpoint retract failed", "service", svc, "err", err)
		}
	}
}

func newIncarnationID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("crypto/rand unavailable: " + err.Error()) // effectively impossible
	}
	return hex.EncodeToString(b[:])
}
