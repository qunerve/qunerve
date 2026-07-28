// Package natstest starts an in-process NATS server with JetStream for
// integration tests. It is imported exclusively from _test files; the
// nats-server dependency is test-only by policy and must never be linked
// into the shipped binary.
//
// Each file groups one concern: natstest.go (starting a plain JetStream
// server, with or without the control-plane bucket provisioned), security.go
// (throwaway TLS and NATS JWT/NKey fixtures for security tests, on top of
// internal/natspki's testing-free generation core).
package natstest
