package control

import (
	"testing"
	"time"
)

func TestFreshnessMonitorEmitsExceededOnceThenNilThenRestoredOnce(t *testing.T) {
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := newFakeClock(start)
	m := NewFreshnessMonitor(60*time.Second, clock)

	// Connected: no event.
	if ev := m.Observe(Freshness{Connected: true}); ev != nil {
		t.Fatalf("Observe() while connected = %+v, want nil", ev)
	}

	// Disconnected but under the cutoff: no event yet.
	clock.Advance(30 * time.Second)
	if ev := m.Observe(Freshness{Connected: false, DisconnectedAt: start}); ev != nil {
		t.Fatalf("Observe() under the cutoff = %+v, want nil", ev)
	}

	// At the cutoff: exactly one threshold-exceeded event.
	clock.Advance(30 * time.Second)
	ev := m.Observe(Freshness{Connected: false, DisconnectedAt: start})
	if ev == nil || ev.Event != "freshness_threshold_exceeded" {
		t.Fatalf("Observe() at the cutoff = %+v, want freshness_threshold_exceeded", ev)
	}
	if ev.Status != StatusDegraded.String() {
		t.Fatalf("exceeded event Status = %q, want %q", ev.Status, StatusDegraded.String())
	}

	// Still stale on the next tick: nil, not a second exceeded event.
	clock.Advance(time.Second)
	if ev := m.Observe(Freshness{Connected: false, DisconnectedAt: start}); ev != nil {
		t.Fatalf("Observe() while still stale = %+v, want nil (already reported)", ev)
	}

	// Recovery: exactly one restored event.
	ev = m.Observe(Freshness{Connected: true})
	if ev == nil || ev.Event != "freshness_restored" {
		t.Fatalf("Observe() on recovery = %+v, want freshness_restored", ev)
	}
	if ev.Status != StatusReady.String() {
		t.Fatalf("restored event Status = %q, want %q", ev.Status, StatusReady.String())
	}

	// Steady state after restoration: nil again, not a repeated restored.
	if ev := m.Observe(Freshness{Connected: true}); ev != nil {
		t.Fatalf("Observe() after restoration = %+v, want nil", ev)
	}
}

func TestFreshnessMonitorNoEventForShortDisconnectBelowCutoff(t *testing.T) {
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := newFakeClock(start)
	m := NewFreshnessMonitor(60*time.Second, clock)

	clock.Advance(5 * time.Second)
	if ev := m.Observe(Freshness{Connected: false, DisconnectedAt: start}); ev != nil {
		t.Fatalf("Observe() = %+v, want nil for a brief disconnect under the cutoff", ev)
	}
	// Recovers before ever crossing the cutoff: no restored event either,
	// since no exceeded event was ever reported for this outage.
	if ev := m.Observe(Freshness{Connected: true}); ev != nil {
		t.Fatalf("Observe() on early recovery = %+v, want nil: no exceeded event was ever reported", ev)
	}
}
