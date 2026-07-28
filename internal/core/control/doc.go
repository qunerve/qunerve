// Package control implements the distributed control-plane mechanism: a
// durable, watched KV bucket of desired state, reconciled independently by
// every runtime into a local effective policy, consulted at the one real
// inbound enforcement point (internal/core/engine's admission gate). This
// package owns the mechanism only — a feature's own schema and enforcement
// policy (the invocation block, and whatever comes after it) lives in that
// feature's own package.
//
// Each file groups one concern: envelope.go (the stored KV shape),
// gate.go (PolicyResolver/AdmissionPolicy, the seam a feature implements),
// store.go (the control-bucket read/write/watch wrapper), reconciler.go
// (the state machine driving status and the resolved policy), freshness.go
// (the staleness data a feature reads), freshness_guard.go and
// freshness_monitor.go (the optional staleness-based denial and its status
// events), observer.go and status.go (the status/audit reporting seam and
// its reporter), clock.go (the testable time source), wrap.go (gating a
// local application's own outbound calls).
package control
