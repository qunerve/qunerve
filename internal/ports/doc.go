// Package ports defines the abstract interfaces between the Qunerve core
// runtime and concrete broker/state backends. The core depends only on
// these interfaces, never on a concrete client library; concrete
// implementations (adapters) live under internal/adapter and keep their
// client library imports isolated there, so swapping or testing a backend
// never touches core code.
//
// This package holds Qunerve's outbound ports only — infrastructure-facing
// contracts required by core packages and implemented by adapters under
// internal/adapter. Inbound ports (a use case a core package exposes, e.g.
// engine.Engine) and contracts bridging two independently-owned core
// packages (e.g. engine.AdmissionGate, bridged to control only at
// internal/compose) stay with the core package that defines them instead of
// moving here — hexagonal architecture requires a dependency direction, not
// a shared folder for every interface that has one.
//
// Each file groups one port family: broker.go (messaging), state.go
// (key-value state), control.go (control-plane reconciliation), peering.go
// (direct peer routing and endpoint discovery).
package ports
