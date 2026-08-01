package payload

import (
	"errors"
	"fmt"
)

// Wire budgets. Every field an invocation carries beside its payload has a
// bound here, because EnvelopeAllowance can only be an allowance if nothing
// it covers is unbounded.
const (
	// EnvelopeAllowance is what the runtime reserves, beyond the payload,
	// for protobuf framing, reserved runtime metadata keys, and the
	// serialized form of metadata. It is a constant rather than a setting:
	// it describes encoding mechanics an operator has no way to evaluate.
	EnvelopeAllowance = 64 << 10

	// MaxApplicationMetadataBytes and MaxApplicationMetadataEntries bound
	// the metadata an application supplies. Entry count is bounded as well
	// as total size because metadata costs per-entry framing on the wire,
	// so size alone does not bound what a map serializes to.
	MaxApplicationMetadataBytes   = 16 << 10
	MaxApplicationMetadataEntries = 64

	// MaxRuntimeMetadataBytes bounds metadata the runtime injects — its
	// reserved keys and W3C trace context. It is a separate budget so that
	// trace context, which an application neither supplies nor controls,
	// cannot consume the allowance an application was promised. Trace
	// baggage is unbounded by design, so this budget is enforced rather
	// than assumed.
	MaxRuntimeMetadataBytes = 8 << 10

	// MaxCallerAssertionBytes is the share of the runtime budget reserved
	// for the caller assertion and the invocation ID it binds.
	//
	// It is a reservation rather than a check because the assertion is
	// attached after this package has already sized the message: signing
	// must precede routing, and this check is outermost. Reserving the
	// assertion's bound here, and bounding the assertion itself at the point
	// it is produced, is what keeps the runtime's own metadata inside the
	// budget it claims. Trace context is therefore trimmed against the
	// remainder, not the whole.
	MaxCallerAssertionBytes = 4 << 10

	// MaxIdentifierBytes bounds a service or method name. Both travel in
	// the envelope, and an identifier longer than this is a defect
	// independent of any size policy.
	MaxIdentifierBytes = 256

	// TransportRailBytes is the message ceiling for the gRPC hops the
	// runtime owns. It is a rail, not the policy: it sits above the largest
	// envelope any valid configuration can produce, so the domain check
	// always rejects an oversized message before a transport does. Keeping
	// it static is only sound because MaxConfiguredPayloadBytes and the
	// peering bound are both capped.
	TransportRailBytes = 32 << 20
)

// Configurable payload bounds. The upper bound keeps max_payload_bytes and
// the peering message bound independent: a payload at the cap plus the
// envelope allowance still clears the peering default, so reaching the cap
// never requires editing a second setting.
const (
	MinConfiguredPayloadBytes     = 64 << 10
	MaxConfiguredPayloadBytes     = 8 << 20
	DefaultConfiguredPayloadBytes = 4 << 20
)

// ErrBrokerIncompatible reports that the broker reconnected to a server
// that cannot carry the resolved policy. Payload-bearing operations fail
// with it rather than being attempted against a limit the broker has
// stopped honoring.
var ErrBrokerIncompatible = errors.New("broker cannot carry the resolved payload limit")

// Policy is the resolved limit on application payloads, fixed for the
// runtime's lifetime. The zero value permits nothing; construct with
// Resolve.
type Policy struct {
	// MaxPayloadBytes is the largest payload an application may send, on
	// any routing path.
	MaxPayloadBytes int64
}

// MaxMessageBytes reports the largest message the runtime will emit under
// this policy — the payload plus everything that travels with it. It is
// what a transport must be able to carry, as distinct from what an
// application may send.
func (p Policy) MaxMessageBytes() int64 { return p.MaxPayloadBytes + EnvelopeAllowance }

// Resolve computes the policy from the configured limit and the transports'
// own maximums, taking the smallest so that a payload accepted here
// succeeds on either routing path.
//
// brokerMax is the broker's advertised maximum; peeringMax is the peering
// message bound, or 0 when peering is disabled. A non-positive result means
// no payload of any size could be sent, which is reported as an error
// rather than resolved to an unusable policy.
func Resolve(configured, brokerMax, peeringMax int64) (Policy, error) {
	limit := configured
	if brokerMax > 0 {
		limit = min(limit, brokerMax-EnvelopeAllowance)
	}
	if peeringMax > 0 {
		limit = min(limit, peeringMax-EnvelopeAllowance)
	}
	if limit <= 0 {
		return Policy{}, fmt.Errorf(
			"payload limit resolves to %d bytes: configured %d, broker maximum %d, peering bound %d, envelope allowance %d",
			limit, configured, brokerMax, peeringMax, EnvelopeAllowance)
	}
	return Policy{MaxPayloadBytes: limit}, nil
}

// ValidateConfigured reports whether a configured payload limit and peering
// message bound can be used together. It is the check that can be made from
// configuration alone; the broker's own maximum is not known until the
// runtime connects, so Resolve makes the rest.
//
// peeringMax is 0 when peering is disabled.
func ValidateConfigured(configured, peeringMax int64) error {
	if configured < MinConfiguredPayloadBytes || configured > MaxConfiguredPayloadBytes {
		return fmt.Errorf("max_payload_bytes is %d, must be between %d and %d",
			configured, MinConfiguredPayloadBytes, MaxConfiguredPayloadBytes)
	}
	if peeringMax == 0 {
		return nil
	}
	if required := configured + EnvelopeAllowance; peeringMax < required {
		return fmt.Errorf("peering max_message_bytes is %d, must be at least %d to carry a %d-byte payload",
			peeringMax, required, configured)
	}
	if peeringMax > TransportRailBytes {
		return fmt.Errorf("peering max_message_bytes is %d, must not exceed %d",
			peeringMax, TransportRailBytes)
	}
	return nil
}
