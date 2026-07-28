// Package natsadapter implements the reference BrokerConnector on NATS
// JetStream and NATS Core. It owns the subject and resource conventions:
// Qunerve-level names (topics, service names) map to broker subjects here
// and nowhere else.
//
// Each file groups one concern: natsadapter.go (connection lifecycle, and
// the ports.BrokerConnector publish/subscribe/request/respond surface),
// statestore.go (ports.StateStore on the qunerve-state KV bucket),
// control.go and controlkv.go (provisioning and ports.ControlStore /
// ports.StatusPublisher for the control-plane bucket), registry.go (the
// peering endpoint registry on a KV bucket).
package natsadapter
