package compose

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/qunerve/qunerve/internal/core/payload"
	"github.com/qunerve/qunerve/internal/peering"
	"github.com/qunerve/qunerve/internal/project"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(bytes.NewBuffer(nil), nil))
}

// The default configuration must resolve to exactly 4 MiB. That figure is
// not arbitrary: it preserves the headroom a peer-routed call already had
// before a single limit was enforced on every path, so an existing
// deployment does not lose capacity by upgrading.
func TestDefaultConfigurationResolvesToFourMiB(t *testing.T) {
	cfg := &project.RuntimeConfig{}
	// The generated broker configuration sets max_payload to the configured
	// payload limit plus the envelope allowance, so this is what a broker
	// this runtime configured advertises back.
	brokerMax := int64(payload.DefaultConfiguredPayloadBytes) + payload.EnvelopeAllowance

	policy, err := resolvePolicy(cfg, brokerMax, quietLogger())
	if err != nil {
		t.Fatalf("resolvePolicy: %v", err)
	}
	if got, want := policy.MaxPayloadBytes, int64(4<<20); got != want {
		t.Errorf("default resolved limit = %d, want %d", got, want)
	}
}

// An unset peering bound must resolve as the listener's own default rather
// than as zero, or enabling peering without naming a size would silently
// drop the peering term out of the minimum.
func TestUnsetPeeringBoundUsesTheListenerDefault(t *testing.T) {
	cfg := &project.RuntimeConfig{
		Peering: project.ResolvedPeering{Enabled: true},
	}
	// Smaller than the listener default, so the peering term is what binds
	// if — and only if — the default was applied.
	brokerMax := int64(payload.MaxConfiguredPayloadBytes) * 4

	policy, err := resolvePolicy(cfg, brokerMax, quietLogger())
	if err != nil {
		t.Fatalf("resolvePolicy: %v", err)
	}
	peeringDefault := int64(peering.DefaultLimits().MaxMessageBytes)
	if policy.MaxPayloadBytes > peeringDefault-payload.EnvelopeAllowance {
		t.Errorf("resolved limit %d exceeds what the default peering bound %d can carry",
			policy.MaxPayloadBytes, peeringDefault)
	}
}

// A broker stricter than configuration lowers the enforced limit, and says
// so with both figures: an operator debugging a size failure otherwise
// measures against a number no longer in force.
func TestStricterBrokerLowersTheLimitAndLogsBothFigures(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))

	const brokerMax = int64(1 << 20)
	cfg := &project.RuntimeConfig{MaxPayloadBytes: payload.DefaultConfiguredPayloadBytes}

	policy, err := resolvePolicy(cfg, brokerMax, log)
	if err != nil {
		t.Fatalf("resolvePolicy: %v", err)
	}
	if want := brokerMax - payload.EnvelopeAllowance; policy.MaxPayloadBytes != want {
		t.Errorf("resolved limit = %d, want %d", policy.MaxPayloadBytes, want)
	}
	logged := out.String()
	for _, want := range []string{"4194304", "983040", "1048576"} {
		if !strings.Contains(logged, want) {
			t.Errorf("log does not name %s: %s", want, logged)
		}
	}
}

// A broker no stricter than configuration is the ordinary case and must not
// produce a warning; a log that fires every startup is one nobody reads.
func TestRoomyBrokerLogsNothing(t *testing.T) {
	var out bytes.Buffer
	log := slog.New(slog.NewTextHandler(&out, nil))

	cfg := &project.RuntimeConfig{MaxPayloadBytes: payload.DefaultConfiguredPayloadBytes}
	if _, err := resolvePolicy(cfg, int64(payload.MaxConfiguredPayloadBytes)*2, log); err != nil {
		t.Fatalf("resolvePolicy: %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("resolving within configuration logged: %s", out.String())
	}
}
