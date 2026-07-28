package control

import (
	"context"
	"errors"
	"testing"
	"time"
)

// recordingPolicy is a minimal AdmissionPolicy test double: it always
// returns the configured err, and records whether Allow was actually
// reached — lets a test prove FreshnessGuard delegated instead of denying
// on its own.
type recordingPolicy struct {
	err    error
	called bool
}

func (p *recordingPolicy) Allow(context.Context, any, AdmissionRequest, Freshness) error {
	p.called = true
	return p.err
}

func TestFreshnessGuardAllowsWhenConnected(t *testing.T) {
	clock := newFakeClock(time.Now())
	policy := &recordingPolicy{}
	g := NewFreshnessGuard(policy, 60*time.Second, clock)

	err := g.Allow(context.Background(), nil, AdmissionRequest{}, Freshness{Connected: true})
	if err != nil {
		t.Fatalf("Allow() = %v, want nil", err)
	}
	if !policy.called {
		t.Fatal("wrapped policy was never reached while connected")
	}
}

func TestFreshnessGuardDelegatesBeforeCutoff(t *testing.T) {
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := newFakeClock(start)
	policy := &recordingPolicy{}
	g := NewFreshnessGuard(policy, 60*time.Second, clock)

	clock.Advance(59 * time.Second)
	err := g.Allow(context.Background(), nil, AdmissionRequest{}, Freshness{Connected: false, DisconnectedAt: start})
	if err != nil {
		t.Fatalf("Allow() = %v, want nil (delegated) just under the cutoff", err)
	}
	if !policy.called {
		t.Fatal("wrapped policy was not reached just under the cutoff")
	}
}

func TestFreshnessGuardDeniesAtExactCutoff(t *testing.T) {
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := newFakeClock(start)
	policy := &recordingPolicy{}
	g := NewFreshnessGuard(policy, 60*time.Second, clock)

	clock.Advance(60 * time.Second)
	err := g.Allow(context.Background(), nil, AdmissionRequest{}, Freshness{Connected: false, DisconnectedAt: start})
	if err == nil {
		t.Fatal("Allow() = nil, want a denial exactly at the cutoff")
	}
	if policy.called {
		t.Fatal("wrapped policy was reached at/after the cutoff — the guard must deny itself, never delegate")
	}

	var denial *AdmissionDenial
	if !errors.As(err, &denial) {
		t.Fatalf("errors.As(err, &denial) = false; err = %v, want *AdmissionDenial", err)
	}
	if denial.Reason != DenialReasonStaleControl {
		t.Fatalf("denial.Reason = %q, want %q", denial.Reason, DenialReasonStaleControl)
	}
	if !errors.Is(err, ErrStaleControl) {
		t.Fatal("errors.Is(err, ErrStaleControl) = false, want true through the wrapped Err")
	}
}

func TestFreshnessGuardDeniesPastCutoff(t *testing.T) {
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := newFakeClock(start)
	policy := &recordingPolicy{}
	g := NewFreshnessGuard(policy, 60*time.Second, clock)

	clock.Advance(5 * time.Minute)
	err := g.Allow(context.Background(), nil, AdmissionRequest{}, Freshness{Connected: false, DisconnectedAt: start})
	if err == nil {
		t.Fatal("Allow() = nil, want a denial well past the cutoff")
	}
	var denial *AdmissionDenial
	if !errors.As(err, &denial) {
		t.Fatalf("errors.As(err, &denial) = false; err = %v", err)
	}
}

func TestFreshnessGuardDelegatesWhenNeverDisconnected(t *testing.T) {
	clock := newFakeClock(time.Now())
	policy := &recordingPolicy{}
	g := NewFreshnessGuard(policy, 60*time.Second, clock)

	// Connected is false but DisconnectedAt is zero: not a real observed
	// outage (e.g. before the first snapshot ever completes), so the guard
	// must not treat this as stale.
	err := g.Allow(context.Background(), nil, AdmissionRequest{}, Freshness{Connected: false})
	if err != nil {
		t.Fatalf("Allow() = %v, want nil (delegated) when DisconnectedAt is zero", err)
	}
	if !policy.called {
		t.Fatal("wrapped policy was not reached")
	}
}

func TestFreshnessGuardPropagatesWrappedPolicyDenial(t *testing.T) {
	clock := newFakeClock(time.Now())
	wantErr := errors.New("invocation block: fleet denied")
	policy := &recordingPolicy{err: wantErr}
	g := NewFreshnessGuard(policy, 60*time.Second, clock)

	err := g.Allow(context.Background(), nil, AdmissionRequest{}, Freshness{Connected: true})
	if !errors.Is(err, wantErr) {
		t.Fatalf("Allow() = %v, want the wrapped policy's own error propagated unchanged", err)
	}
	var denial *AdmissionDenial
	if errors.As(err, &denial) {
		t.Fatal("a wrapped policy's own denial must not be misclassified as AdmissionDenial")
	}
}
