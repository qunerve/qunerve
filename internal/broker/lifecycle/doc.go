// Package lifecycle owns the managed broker's parent-side use cases.
//
// It applies a hexagonal architecture boundary: the lifecycle Service
// owns the use cases and their ordering (start, stop, status, etc.).
// Inbound adapters (like the CLI) invoke it. Outbound ports describe
// the cohesive capabilities it requires (Environment, Supervisor,
// Control, Provisioner).
package lifecycle
