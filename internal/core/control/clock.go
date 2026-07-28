package control

import "time"

// Clock abstracts the timestamps a Reconciler produces and compares
// (DisconnectedAt, appliedAt, and the Age they derive) so freshness logic can
// be tested against a controllable value instead of real wall-clock sleeps.
// It deliberately covers only Now — backoff waits and the connectivity poll
// ticker remain on real time, since making those deterministic too would
// need a separate timer/ticker abstraction this package does not provide.
type Clock interface {
	Now() time.Time
}

type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

// NewRealClock returns the production Clock. Composition constructs exactly
// one instance and shares it across the reconciler and any feature (e.g.
// FreshnessGuard/FreshnessMonitor) that must agree with it about what "now"
// is.
func NewRealClock() Clock { return realClock{} }
