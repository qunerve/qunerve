// Package cliprocess tracks locally started qunerve instances — sidecars
// (`qunerve run --detach`) and the managed broker child alike — one
// directory per instance, holding its PID, its config path, and its log
// file. This is local, single-host process bookkeeping only: it has no
// relation to the mesh's own distributed control plane.
//
// An ordinary registration (Claim/Finalize) carries only that generic
// state. A typed KindBroker registration (ClaimBroker/FinalizeBroker)
// carries more: a launch identifier minted fresh per claim episode, the
// project root, the effective-config path, the control-socket path, a
// configuration digest, and a deployment security identity — together,
// everything a later caller needs to confirm a registration still names
// the exact broker launch it claims to, not merely a process that happens
// to hold the same PID or the same (always identical, across every
// launch of one project) config path. FinalizeBroker requires every one
// of these fields; Get refuses a finalized KindBroker registration
// missing any of them as corruption rather than silently reporting empty
// strings.
//
// This package has no notion of the broker's own control protocol — it
// is deliberately broker-agnostic infrastructure also used for untyped
// sidecar registrations — so it cannot verify a KindBroker registration's
// PID against anything beyond a signal-0 liveness probe on its own. The
// higher-level broker package closes that gap without an import-direction
// violation: it sets BrokerLivenessVerifier, a package-var hook, to its
// own control-socket handshake at init time, and this package's reclaim
// decision (aliveInDir) consults it for a KindBroker registration whose
// PID passes signal-0, so an unrelated process holding a reused PID can
// never block a fresh broker claim indefinitely.
package cliprocess
