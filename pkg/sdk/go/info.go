package qunerve

import (
	"crypto/rand"
	"fmt"
)

// Info describes the application to the runtime and the mesh. All fields
// are optional; the zero value is valid and preserves anonymous behavior.
// Info is informational, never authentication: it drives telemetry
// attribution — authorization identity comes from the transport, not from
// here.
type Info struct {
	// Name is the logical service name, e.g. "inventory-service". Stamped
	// on telemetry as service.name. It is not the state key namespace,
	// which stays operator configuration.
	Name string
	// Version is the application version, e.g. "1.4.2" (service.version).
	Version string
	// InstanceID uniquely identifies this client instance
	// (service.instance.id). Left empty, NewClient generates a fresh UUID —
	// preset it only where a test needs determinism.
	InstanceID string
	// Labels are free-form descriptors: team, env, region…
	Labels map[string]string
}

// NewID returns a random UUIDv4 in canonical form, implemented on
// crypto/rand — no dependency required.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand unavailable: %v", err)) // effectively impossible
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // Set the UUID variant bits.
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
