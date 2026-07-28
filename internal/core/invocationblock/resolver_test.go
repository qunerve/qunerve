package invocationblock

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/core/control"
)

func envelope(t *testing.T, deny bool) control.Envelope {
	t.Helper()
	data, err := json.Marshal(map[string]bool{"deny": deny})
	if err != nil {
		t.Fatal(err)
	}
	return control.Envelope{
		Version:   CurrentVersion,
		Actor:     "operator:alice",
		Reason:    "test",
		ChangedAt: time.Now(),
		Data:      data,
	}
}

func TestResolveGlobalAndServiceIndependentlyDeny(t *testing.T) {
	snapshot := map[string]control.Envelope{
		"block.global":                  envelope(t, true),
		"block.service.payment-service": envelope(t, true),
	}
	got, err := (Resolver{}).Resolve(snapshot)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	policy := got.(Policy)
	if !policy.Global {
		t.Error("Policy.Global = false, want true")
	}
	if _, ok := policy.DeniedServices["payment-service"]; !ok {
		t.Error("payment-service not in DeniedServices")
	}
}

func TestResolveDenyFalseContributesNothing(t *testing.T) {
	snapshot := map[string]control.Envelope{
		"block.global": envelope(t, false),
	}
	got, err := (Resolver{}).Resolve(snapshot)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	policy := got.(Policy)
	if policy.Global {
		t.Error("Policy.Global = true, want false for an explicit deny:false record")
	}
}

func TestResolveMissingKeyMeansNoRule(t *testing.T) {
	// A tombstoned/removed key is simply absent from the snapshot the
	// reconciler passes in — Resolve never sees it, so it contributes
	// nothing by construction.
	got, err := (Resolver{}).Resolve(map[string]control.Envelope{})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	policy := got.(Policy)
	if policy.Global || len(policy.DeniedServices) != 0 {
		t.Fatalf("Resolve(empty snapshot) = %+v, want an empty policy", policy)
	}
}

func TestResolveFailsWholeCandidateOnOneMalformedKey(t *testing.T) {
	snapshot := map[string]control.Envelope{
		"block.global":  envelope(t, true),
		"block.invalid": envelope(t, true),
	}
	if _, err := (Resolver{}).Resolve(snapshot); err == nil {
		t.Fatal("Resolve with one malformed key: want error, got nil")
	}
}

func TestResolveServiceRulesDoNotInterfere(t *testing.T) {
	snapshot := map[string]control.Envelope{
		"block.service.a": envelope(t, true),
		"block.service.b": envelope(t, false),
	}
	got, err := (Resolver{}).Resolve(snapshot)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	policy := got.(Policy)
	if _, ok := policy.DeniedServices["a"]; !ok {
		t.Error("service a not denied")
	}
	if _, ok := policy.DeniedServices["b"]; ok {
		t.Error("service b unexpectedly denied")
	}
}
