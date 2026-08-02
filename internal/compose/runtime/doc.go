// Package runtime assembles the runtime core — broker driver, state store,
// engine, and tracing — from validated configuration. It is the single
// composition path shared by both driving entry points, the sidecar daemon
// (cmd/qunerve) and the embedded SDK adapter (pkg/sdk/go/embedded), so the
// two modes cannot drift apart.
//
// It is a composition root: it may reach every other layer, and in exchange
// nothing under internal/ imports it. Only entry points do.
//
// Each file groups one concern: compose.go (New, the actual composition
// logic), runtime.go (the assembled Runtime type and its lifecycle),
// control.go (invocation-block activation and the engine-to-control
// admission bridge).
package runtime
