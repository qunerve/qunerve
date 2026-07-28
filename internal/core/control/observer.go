package control

// Observer is notified of the reconciler's current Freshness at each of its
// own observation points (the connectivity poll tick, each reconnect retry
// attempt, and once more immediately after a successful recovery) and may
// return a StatusEvent to enqueue for reporting. A nil return means nothing
// worth reporting happened. Observe must be fast and non-blocking — it runs
// on the reconciler's own single event-processing goroutine.
type Observer interface {
	Observe(Freshness) *StatusEvent
}
