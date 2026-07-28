// Package qunerve is the native Go SDK's port: the mode-agnostic Client
// interface, its data types, and the idiomatic error taxonomy. It carries
// no transport — each deployment mode is an adapter in its own subpackage,
// chosen at compile time:
//
//   - sidecar:  gRPC over the sidecar's Unix Domain Socket
//   - embedded: the runtime linked in-process, no daemon and no gRPC
//
// Application code depends on this package alone and receives a Client from
// whichever adapter it imports, so switching modes never touches call sites.
//
// Each file groups one concern: client.go (the Client interface and its
// data/error types), info.go (Info, the app-declared identity, and
// NewID's UUID generation).
package qunerve
