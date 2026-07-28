package control

import (
	"sync"
	"time"
)

// FreshnessMonitor implements Observer, translating the same maxDisconnected
// cutoff FreshnessGuard enforces into at most one "freshness_threshold_exceeded"
// event per outage and at most one "freshness_restored" event once a
// threshold-exceeded outage recovers — never one event per rejected
// invocation. Constructed with the same maxDisconnected and clock instance
// passed to NewFreshnessGuard and NewReconciler, so the guard, the monitor,
// and the reconciler's own DisconnectedAt stamp are never reasoning about
// three different clocks.
type FreshnessMonitor struct {
	maxDisconnected time.Duration
	clock           Clock

	mu       sync.Mutex
	exceeded bool // an unresolved threshold-exceeded event is outstanding
}

func NewFreshnessMonitor(maxDisconnected time.Duration, clock Clock) *FreshnessMonitor {
	return &FreshnessMonitor{maxDisconnected: maxDisconnected, clock: clock}
}

// Observe implements Observer. It must be fast and non-blocking: no NATS
// call, no goroutine, only a mutex-guarded comparison against the last
// reported transition.
func (m *FreshnessMonitor) Observe(f Freshness) *StatusEvent {
	stale := !f.Connected && !f.DisconnectedAt.IsZero() && m.clock.Now().Sub(f.DisconnectedAt) >= m.maxDisconnected

	m.mu.Lock()
	defer m.mu.Unlock()
	switch {
	case stale && !m.exceeded:
		m.exceeded = true
		return &StatusEvent{Status: StatusDegraded.String(), Event: "freshness_threshold_exceeded"}
	case !stale && m.exceeded:
		m.exceeded = false
		return &StatusEvent{Status: StatusReady.String(), Event: "freshness_restored"}
	default:
		return nil
	}
}

var _ Observer = (*FreshnessMonitor)(nil)
