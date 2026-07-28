// Package embedded is the embedded-mode adapter of the SDK Client port
// (pkg/sdk/go): it links the runtime core into the application process and
// drives the engine directly — no daemon, no socket, no gRPC. Its
// sidecar-mode counterpart lives in pkg/sdk/go/sidecar; application code
// depends on the port and picks an adapter at compile time.
//
// Importing this package links the engine and broker drivers into the
// binary. Runtime semantics — routing, delivery, state, at-least-once —
// come from the same engine the daemon runs, composed through the same
// internal/compose path, so the two modes cannot drift.
//
// Each file groups one concern: embedded.go (Options, NewClient, and
// translating them into the daemon's configuration schema), client.go (the
// Client implementation driving the engine directly), errors.go (mapping
// the engine's failure taxonomy onto the SDK's sentinel errors).
package embedded
