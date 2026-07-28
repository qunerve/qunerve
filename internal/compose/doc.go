// Package compose assembles the runtime core — broker driver, state store,
// engine, and tracing — from validated configuration. It is the single
// composition path shared by both driving entry points, the sidecar daemon
// (cmd/qunerve) and the embedded SDK adapter (pkg/sdk/go/embedded), so the
// two modes cannot drift apart.
//
// Each file groups one concern: compose.go (NewRuntime, the actual
// composition logic), runtime.go (the assembled Runtime type and its
// lifecycle), control.go (invocation-block activation and the
// engine-to-control admission bridge).
package compose
