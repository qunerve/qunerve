// Package peering implements the direct sidecar-to-sidecar data plane:
// lazily established peer sessions carry unary invokes between nodes, while
// NATS remains the coordinator — bootstrap directory, topology hub, and
// durable backstop. Broker subject routing stays the default; this driver
// is opt-in per deployment. Unauthenticated (cleartext gRPC/HTTP-2) unless
// Config.TLS is set, in which case every peer connection is mutual TLS;
// without it, restrict to trusted networks.
//
// Transport note: gRPC only lets the dialing side initiate calls, so each
// direction's invokes ride the connection that side dialed. The pair-level
// "one session" is the control relationship: exactly one bidirectional
// control channel exists per pair, chosen by the collision rule, and it
// carries both directions' control messages.
//
// Each file groups one concern: peering.go (Config/Peering, the assembled
// driver's construction and lifecycle), router.go (ports.PeerRouter: route
// lookup and the commit point), session.go (per-peer gRPC sessions and the
// control-channel collision rule), table.go (the route table, with flap
// damping), server.go (the network-facing peering listener), announcer.go
// (mirroring local registrations into the endpoint registry), tls.go
// (mutual TLS credentials for the peering port), wrap.go (routing a local
// application's own outbound calls through a peer session first).
package peering
