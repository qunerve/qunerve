package peering

import (
	"log/slog"
	"sync"
	"time"

	"github.com/qunerve/qunerve/internal/ports"
)

// Flap damping parameters: an instance bouncing up and down must not churn
// the route table or keep attracting traffic between bounces.
const (
	flapWindow    = 60 * time.Second
	flapThreshold = 3
	// Quarantine cooldowns escalate per repeated offense and reset only
	// after a sustained healthy period.
	flapCooldownMin   = 1 * time.Minute
	flapCooldownMax   = 15 * time.Minute
	flapHealthyPeriod = 5 * time.Minute
)

// route is one live instance of a target service.
type route struct {
	ep ports.PeerEndpoint
}

// flapState tracks an instance's up/down transitions for damping.
type flapState struct {
	transitions []time.Time // within flapWindow
	quarantined time.Time   // zero when not quarantined
	cooldown    time.Duration
	lastOffense time.Time
}

// routeTable maps target services to peer routes. It is a
// cache over the endpoint registry: entries are keyed by instance ID,
// events apply only when their registry revision advances the stored one,
// and selection is round-robin among non-quarantined routes.
type routeTable struct {
	log   *slog.Logger
	now   func() time.Time // injectable for tests
	mu    sync.Mutex
	bySvc map[string][]route
	next  map[string]int
	// revisions and flaps are keyed by instance ID and survive route
	// removal, so a stale re-announce of a withdrawn instance is still
	// rejected and a bouncing instance keeps its flap history.
	revisions map[string]uint64
	flaps     map[string]*flapState
}

func newRouteTable(log *slog.Logger) *routeTable {
	return &routeTable{
		log:       log,
		now:       time.Now,
		bySvc:     map[string][]route{},
		next:      map[string]int{},
		revisions: map[string]uint64{},
		flaps:     map[string]*flapState{},
	}
}

// Apply folds one registry event into the table, enforcing the monotonic
// revision rule: events at or below the stored revision for the instance
// are discarded, so a replayed snapshot cannot resurrect a withdrawn
// route.
func (t *routeTable) Apply(ev ports.EndpointEvent) {
	ep := ev.Endpoint
	t.mu.Lock()
	defer t.mu.Unlock()

	if ep.Revision <= t.revisions[ep.InstanceID] {
		return
	}
	t.revisions[ep.InstanceID] = ep.Revision

	if ev.Deleted {
		t.removeLocked(ep.ServiceName, ep.InstanceID)
		t.recordTransitionLocked(ep.InstanceID)
		return
	}

	// Upsert by instance ID; discard events for an older endpoint
	// generation than the one stored.
	list := t.bySvc[ep.ServiceName]
	for i, r := range list {
		if r.ep.InstanceID == ep.InstanceID {
			if ep.Generation < r.ep.Generation {
				return
			}
			list[i].ep = ep
			return
		}
	}
	t.bySvc[ep.ServiceName] = append(list, route{ep: ep})
	t.recordTransitionLocked(ep.InstanceID)
}

// Pick returns the next non-quarantined route for serviceName round-robin,
// or nil when none is usable.
func (t *routeTable) Pick(serviceName string) *ports.PeerEndpoint {
	t.mu.Lock()
	defer t.mu.Unlock()

	list := t.bySvc[serviceName]
	n := len(list)
	if n == 0 {
		return nil
	}
	start := t.next[serviceName]
	t.next[serviceName]++
	for i := range n {
		r := list[(start+i)%n]
		if t.quarantinedLocked(r.ep.InstanceID) {
			continue
		}
		ep := r.ep
		return &ep
	}
	return nil
}

// Withdraw removes every route through the given node — the peer announced
// it is draining: no new calls route to it.
func (t *routeTable) Withdraw(nodeID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for svc, list := range t.bySvc {
		kept := list[:0]
		for _, r := range list {
			if r.ep.NodeID != nodeID {
				kept = append(kept, r)
			}
		}
		if len(kept) == 0 {
			delete(t.bySvc, svc)
			delete(t.next, svc)
		} else {
			t.bySvc[svc] = kept
		}
	}
}

// Has reports whether at least one usable (non-quarantined) route exists
// for serviceName, without advancing the round-robin cursor.
func (t *routeTable) Has(serviceName string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, r := range t.bySvc[serviceName] {
		if !t.quarantinedLocked(r.ep.InstanceID) {
			return true
		}
	}
	return false
}

// QuarantinedRoutes reports the current quarantine count (metrics surface).
func (t *routeTable) QuarantinedRoutes() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	n := 0
	for id := range t.flaps {
		if t.quarantinedLocked(id) {
			n++
		}
	}
	return n
}

func (t *routeTable) removeLocked(serviceName, instanceID string) {
	list := t.bySvc[serviceName]
	for i, r := range list {
		if r.ep.InstanceID == instanceID {
			t.bySvc[serviceName] = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(t.bySvc[serviceName]) == 0 {
		delete(t.bySvc, serviceName)
		delete(t.next, serviceName)
	}
}

// recordTransitionLocked scores one up/down transition and quarantines the
// instance past the threshold, with escalating cooldowns.
func (t *routeTable) recordTransitionLocked(instanceID string) {
	now := t.now()
	fs := t.flaps[instanceID]
	if fs == nil {
		fs = &flapState{}
		t.flaps[instanceID] = fs
	}

	// A sustained healthy period fully resets the escalation.
	if !fs.lastOffense.IsZero() && now.Sub(fs.lastOffense) > flapHealthyPeriod {
		fs.cooldown = 0
		fs.transitions = nil
	}

	// Slide the window.
	kept := fs.transitions[:0]
	for _, ts := range fs.transitions {
		if now.Sub(ts) <= flapWindow {
			kept = append(kept, ts)
		}
	}
	fs.transitions = append(kept, now)

	if len(fs.transitions) >= flapThreshold {
		if fs.cooldown == 0 {
			fs.cooldown = flapCooldownMin
		} else {
			fs.cooldown = min(fs.cooldown*5, flapCooldownMax)
		}
		fs.quarantined = now
		fs.lastOffense = now
		fs.transitions = nil
		t.log.Warn("peering: route quarantined for flapping",
			"instance", instanceID, "cooldown", fs.cooldown)
	}
}

func (t *routeTable) quarantinedLocked(instanceID string) bool {
	fs := t.flaps[instanceID]
	if fs == nil || fs.quarantined.IsZero() {
		return false
	}
	if t.now().Sub(fs.quarantined) > fs.cooldown {
		fs.quarantined = time.Time{}
		return false
	}
	return true
}
