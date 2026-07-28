package control

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrStaleControl is the sentinel every DenialReasonStaleControl
// AdmissionDenial wraps. Callers classify a freshness denial with
// errors.As(err, &denial) or errors.Is(err, ErrStaleControl) — never by
// parsing an error string.
var ErrStaleControl = errors.New("control policy stale: disconnected past the configured cutoff")

// DenialReason classifies why FreshnessGuard denied a call, distinct from
// whatever the wrapped policy itself might deny for.
type DenialReason string

// DenialReasonStaleControl is the one reason this package produces today: the
// runtime has been disconnected for at least the guard's configured
// maxDisconnected.
const DenialReasonStaleControl DenialReason = "stale_control"

// AdmissionDenial is FreshnessGuard's typed denial, letting a caller
// distinguish "stale control plane" from any error the wrapped policy
// returns without parsing strings. Err is always constructed non-nil — the
// one call site that builds AdmissionDenial always wraps ErrStaleControl (or
// a future reason's own sentinel).
type AdmissionDenial struct {
	Reason DenialReason
	Err    error
}

func (e *AdmissionDenial) Error() string { return e.Err.Error() }
func (e *AdmissionDenial) Unwrap() error { return e.Err }

// FreshnessGuard wraps an AdmissionPolicy and denies once the runtime has
// been disconnected for at least maxDisconnected; otherwise it is a pure
// pass-through to policy. It never reads a package-level constant itself —
// maxDisconnected and clock are supplied once, by the one product-
// composition call site that constructs it, so a future change to how that
// duration is decided touches that one call site only, never this type's
// own logic.
type FreshnessGuard struct {
	policy          AdmissionPolicy
	maxDisconnected time.Duration
	clock           Clock
}

func NewFreshnessGuard(policy AdmissionPolicy, maxDisconnected time.Duration, clock Clock) *FreshnessGuard {
	return &FreshnessGuard{policy: policy, maxDisconnected: maxDisconnected, clock: clock}
}

// Allow implements AdmissionPolicy, so FreshnessGuard transparently wraps
// any other AdmissionPolicy. The cutoff is evaluated only when freshness is
// disconnected and DisconnectedAt is non-zero — a connected runtime, or one
// that has never disconnected, always delegates straight to the wrapped
// policy.
func (g *FreshnessGuard) Allow(ctx context.Context, policy any, request AdmissionRequest, freshness Freshness) error {
	if !freshness.Connected && !freshness.DisconnectedAt.IsZero() {
		if disconnectedFor := g.clock.Now().Sub(freshness.DisconnectedAt); disconnectedFor >= g.maxDisconnected {
			return &AdmissionDenial{
				Reason: DenialReasonStaleControl,
				Err:    fmt.Errorf("%w: disconnected for %s", ErrStaleControl, disconnectedFor),
			}
		}
	}
	return g.policy.Allow(ctx, policy, request, freshness)
}

var _ AdmissionPolicy = (*FreshnessGuard)(nil)
