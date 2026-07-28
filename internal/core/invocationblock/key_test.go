package invocationblock

import "testing"

func TestParseKeyGlobal(t *testing.T) {
	key, err := ParseKey("block.global")
	if err != nil {
		t.Fatalf("ParseKey(block.global): %v", err)
	}
	if key.Scope != ScopeGlobal {
		t.Fatalf("Scope = %v, want ScopeGlobal", key.Scope)
	}
}

func TestParseKeyService(t *testing.T) {
	key, err := ParseKey("block.service.payment-service")
	if err != nil {
		t.Fatalf("ParseKey(block.service.payment-service): %v", err)
	}
	if key.Scope != ScopeService {
		t.Fatalf("Scope = %v, want ScopeService", key.Scope)
	}
	if key.ServiceName != "payment-service" {
		t.Fatalf("ServiceName = %q, want payment-service", key.ServiceName)
	}
}

func TestParseKeyRejectsInvalid(t *testing.T) {
	for _, raw := range []string{
		"",
		"block",
		"block.",
		"block.service.",
		"block.service.UPPERCASE",
		"block.service.bad.name",
		"block.service.qunerve",
		"block.runtime.foo",
		"block.globalx",
		"not-block-at-all",
	} {
		if _, err := ParseKey(raw); err == nil {
			t.Errorf("ParseKey(%q): want error, got nil", raw)
		}
	}
}
