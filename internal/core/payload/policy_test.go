package payload

import (
	"errors"
	"strings"
	"testing"

	"github.com/qunerve/qunerve/internal/ports"
)

func TestResolveTakesTheSmallestBound(t *testing.T) {
	tests := []struct {
		name                              string
		configured, brokerMax, peeringMax int64
		want                              int64
	}{
		{
			name:       "configured wins when transports are roomy",
			configured: 4 << 20, brokerMax: 8 << 20, peeringMax: 16 << 20,
			want: 4 << 20,
		},
		{
			name:       "a stricter broker lowers the limit",
			configured: 4 << 20, brokerMax: 1 << 20, peeringMax: 16 << 20,
			want: 1<<20 - EnvelopeAllowance,
		},
		{
			name:       "a stricter peering bound lowers the limit",
			configured: 4 << 20, brokerMax: 8 << 20, peeringMax: 2 << 20,
			want: 2<<20 - EnvelopeAllowance,
		},
		{
			name:       "peering disabled drops out of the minimum",
			configured: 4 << 20, brokerMax: 8 << 20, peeringMax: 0,
			want: 4 << 20,
		},
		{
			name:       "an unknown broker maximum drops out of the minimum",
			configured: 4 << 20, brokerMax: 0, peeringMax: 16 << 20,
			want: 4 << 20,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Resolve(tt.configured, tt.brokerMax, tt.peeringMax)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if got.MaxPayloadBytes != tt.want {
				t.Errorf("MaxPayloadBytes = %d, want %d", got.MaxPayloadBytes, tt.want)
			}
		})
	}
}

func TestResolveFailsWhenNoPayloadCouldFit(t *testing.T) {
	_, err := Resolve(4<<20, EnvelopeAllowance, 0)
	if err == nil {
		t.Fatal("Resolve succeeded with a broker maximum at the envelope allowance")
	}
	// The error must name every term, so an operator can see which one is
	// responsible without reproducing the arithmetic.
	for _, want := range []string{"4194304", "65536"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %s", err, want)
		}
	}
}

func TestMaxMessageBytesAddsTheAllowance(t *testing.T) {
	p := Policy{MaxPayloadBytes: 4 << 20}
	if got, want := p.MaxMessageBytes(), int64(4<<20+EnvelopeAllowance); got != want {
		t.Errorf("MaxMessageBytes = %d, want %d", got, want)
	}
}

func TestValidateConfigured(t *testing.T) {
	tests := []struct {
		name                   string
		configured, peeringMax int64
		wantErr                bool
	}{
		{"default against the peering default", DefaultConfiguredPayloadBytes, 16 << 20, false},
		{"at the cap against the peering default", MaxConfiguredPayloadBytes, 16 << 20, false},
		{"at the floor", MinConfiguredPayloadBytes, 16 << 20, false},
		{"below the floor", MinConfiguredPayloadBytes - 1, 16 << 20, true},
		{"above the cap", MaxConfiguredPayloadBytes + 1, 16 << 20, true},
		{"peering bound too small for the payload", 4 << 20, 4 << 20, true},
		{"peering bound above the transport rail", 4 << 20, TransportRailBytes + 1, true},
		{"peering disabled skips the peering checks", 4 << 20, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateConfigured(tt.configured, tt.peeringMax)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateConfigured(%d, %d) = %v, wantErr %v",
					tt.configured, tt.peeringMax, err, tt.wantErr)
			}
		})
	}
}

// The cap on max_payload_bytes exists so that reaching it never forces an
// operator to also raise the peering bound. If this fails, the two settings
// are no longer independent and the "configure the limit once" contract is
// broken at the boundary.
func TestPayloadCapIsReachableWithTheDefaultPeeringBound(t *testing.T) {
	const peeringDefault = 16 << 20
	if err := ValidateConfigured(MaxConfiguredPayloadBytes, peeringDefault); err != nil {
		t.Fatalf("max_payload_bytes at its cap rejected against the default peering bound: %v", err)
	}
}

// The rail must clear the largest envelope any valid configuration can
// produce; a static rail is only sound while that holds.
func TestTransportRailClearsTheLargestValidEnvelope(t *testing.T) {
	largest := int64(MaxConfiguredPayloadBytes) + EnvelopeAllowance
	if TransportRailBytes <= largest {
		t.Fatalf("transport rail %d does not exceed the largest valid envelope %d",
			TransportRailBytes, largest)
	}
}

func TestTruncateCutsOnRuneBoundaries(t *testing.T) {
	// "é" is two bytes; cutting at 1 must not leave half of it.
	if got := Truncate("aé", 2); got != "a" {
		t.Errorf("Truncate(%q, 2) = %q, want %q", "aé", got, "a")
	}
	if got := Truncate("abc", 10); got != "abc" {
		t.Errorf("Truncate under the limit altered the string: %q", got)
	}
	if got := Truncate("abcdef", 3); got != "abc" {
		t.Errorf("Truncate(%q, 3) = %q, want %q", "abcdef", got, "abc")
	}
}

func TestErrorsAreDistinguishable(t *testing.T) {
	if errors.Is(ports.ErrTooLarge, ErrBrokerIncompatible) {
		t.Error("size rejection and broker incompatibility must not compare equal")
	}
}

// The caller assertion's reservation must leave room for the trace context
// the runtime also injects; a reservation equal to the whole budget would
// mean trace context could never be sent at all.
func TestCallerAssertionReservationLeavesRuntimeBudget(t *testing.T) {
	if MaxCallerAssertionBytes >= MaxRuntimeMetadataBytes {
		t.Fatalf("caller assertion reserves %d of a %d-byte runtime budget, leaving nothing for trace context",
			MaxCallerAssertionBytes, MaxRuntimeMetadataBytes)
	}
	if maxTrimmableRuntimeBytes <= 0 {
		t.Fatalf("trimmable runtime budget is %d", maxTrimmableRuntimeBytes)
	}
}
