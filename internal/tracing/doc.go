// Package tracing wires OpenTelemetry into the sidecar: distributed trace
// context is extracted from incoming gRPC metadata, spans wrap broker-bound
// operations, and the context is injected into outbound message metadata,
// which the broker connector transports as headers. Gated by tracing.enabled;
// when disabled every operation is a no-op passthrough.
package tracing
