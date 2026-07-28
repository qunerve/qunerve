package control

import "time"

// Freshness reports how stale the current resolved policy is, as data, not
// a decision. Age is computed fresh on every read from
// when the policy was last actually applied — never cached as an
// already-calculated duration, which would itself go stale just sitting in
// memory between admission checks.
//
// The mechanism does not decide fail-open-on-disconnect on a feature's
// behalf: a degraded runtime continuing to serve on last-known state is a
// feature's own choice. AdmissionPolicy implementations receive Freshness
// alongside the resolved policy so they can make that choice themselves.
type Freshness struct {
	// Age is how long ago the current policy was last successfully applied.
	// It is observability data, not a disconnection timer: a runtime that
	// stays connected with nothing new to apply has a growing Age that
	// implies nothing about connectivity — use DisconnectedAt for that.
	Age time.Duration
	// Connected is deliberately stronger than plain transport liveness: it
	// is true only after this runtime has verified a complete control
	// snapshot since its last disconnection, not merely because the
	// underlying socket reports healthy. false does not by itself mean the
	// policy is unusable — that judgment belongs to the feature reading
	// this value.
	Connected bool
	// DisconnectedAt is the timestamp of the most recent connected-to-
	// disconnected edge; zero while connected. It is set once per outage
	// (repeated observations of the same outage don't move it) and cleared
	// only by the next successful snapshot publish.
	DisconnectedAt time.Time
}
