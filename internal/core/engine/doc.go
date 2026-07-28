// Package engine implements the Qunerve runtime semantics — invocation
// dispatch and correlation, pub/sub ack policy, and state CAS mapping — on
// plain Go types against the port abstractions (internal/ports).
//
// This package must not import gRPC, generated protobuf packages, or
// UDS/listener concerns: it is the entry point for the embedded mode too,
// and is guarded by the engine-import-check make target.
//
// Each file groups one concern: engine.go (the Engine interface,
// engineImpl, and construction), admission.go (the AdmissionGate seam),
// dispatch.go (local, in-process delivery to a registered service),
// rpc.go (the caller/callee synchronous-invocation core), pubsub.go
// (Publish/Subscribe), state.go (GetState/SetState/DeleteState).
package engine
