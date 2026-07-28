package natsadapter

import (
	"context"
	"errors"
	"testing"

	"github.com/qunerve/qunerve/internal/ports"
	"github.com/qunerve/qunerve/test/natstest"
)

func stateStore(t *testing.T) *StateStore {
	t.Helper()
	return connect(t, natstest.Start(t)).StateStore()
}

func TestStateGetMissingKey(t *testing.T) {
	s := stateStore(t)
	if _, _, err := s.Get(context.Background(), "absent"); !errors.Is(err, ports.ErrKeyNotFound) {
		t.Fatalf("Get(absent) = %v, want ErrKeyNotFound", err)
	}
}

func TestStateSetGetRoundTrip(t *testing.T) {
	s := stateStore(t)
	ctx := context.Background()

	v1, err := s.Set(ctx, &ports.StateItem{Key: "inventory:widget_abc", Value: []byte(`{"quantity":100}`)})
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if v1 == 0 {
		t.Error("Set returned zero revision")
	}

	value, version, err := s.Get(ctx, "inventory:widget_abc")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(value) != `{"quantity":100}` || version != v1 {
		t.Errorf("Get = (%s, %d), want (…100}, %d)", value, version, v1)
	}
}

func TestStateCAS(t *testing.T) {
	s := stateStore(t)
	ctx := context.Background()

	v1, err := s.Set(ctx, &ports.StateItem{Key: "k", Value: []byte("a")})
	if err != nil {
		t.Fatal(err)
	}

	// Correct expected version succeeds and returns the new revision so the
	// caller can chain CAS updates without a re-read.
	v2, err := s.Set(ctx, &ports.StateItem{Key: "k", Value: []byte("b"), ExpectedVersion: v1})
	if err != nil {
		t.Fatalf("CAS with correct version: %v", err)
	}
	if v2 <= v1 {
		t.Errorf("revision did not advance: %d -> %d", v1, v2)
	}

	// Stale version conflicts.
	if _, err := s.Set(ctx, &ports.StateItem{Key: "k", Value: []byte("c"), ExpectedVersion: v1}); !errors.Is(err, ports.ErrVersionConflict) {
		t.Fatalf("stale CAS = %v, want ErrVersionConflict", err)
	}

	// CAS against a missing key conflicts too.
	if _, err := s.Set(ctx, &ports.StateItem{Key: "ghost", Value: []byte("x"), ExpectedVersion: 7}); !errors.Is(err, ports.ErrVersionConflict) {
		t.Fatalf("CAS on missing key = %v, want ErrVersionConflict", err)
	}
}

func TestStateDeleteIsIdempotent(t *testing.T) {
	s := stateStore(t)
	ctx := context.Background()

	if _, err := s.Set(ctx, &ports.StateItem{Key: "k", Value: []byte("v")}); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "k"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, _, err := s.Get(ctx, "k"); !errors.Is(err, ports.ErrKeyNotFound) {
		t.Fatalf("Get after delete = %v, want ErrKeyNotFound", err)
	}
	if err := s.Delete(ctx, "k"); err != nil {
		t.Fatalf("second Delete: %v", err)
	}
	if err := s.Delete(ctx, "never-existed"); err != nil {
		t.Fatalf("Delete missing key: %v", err)
	}
}

func TestStateKeysAreUnrestricted(t *testing.T) {
	// Keys outside the NATS KV charset must work transparently via
	// percent-encoding — including ':', spaces, unicode, and '%' itself.
	s := stateStore(t)
	ctx := context.Background()

	keys := []string{
		"inventory:widget_abc",
		"key with spaces",
		"emoji-🔑",
		"literal=41escape", // must not collide with "literalAescape"
		"literalAescape",
		".leading.dot.",
	}
	for i, key := range keys {
		if _, err := s.Set(ctx, &ports.StateItem{Key: key, Value: []byte{byte('0' + i)}}); err != nil {
			t.Fatalf("Set(%q): %v", key, err)
		}
	}
	for i, key := range keys {
		value, _, err := s.Get(ctx, key)
		if err != nil {
			t.Fatalf("Get(%q): %v", key, err)
		}
		if string(value) != string(byte('0'+i)) {
			t.Errorf("Get(%q) = %q — key collision after encoding", key, value)
		}
	}
}

func TestEncodeKeyInjective(t *testing.T) {
	pairs := [][2]string{
		{"a.b", "a=2Eb"},
		{"a=2Eb", "a=3D2Eb"}, // '=' escaped, so pre-encoded input cannot collide
	}
	seen := map[string]string{}
	for _, p := range pairs {
		got := encodeKey(p[0])
		if got != p[1] {
			t.Errorf("encodeKey(%q) = %q, want %q", p[0], got, p[1])
		}
		if prev, dup := seen[got]; dup {
			t.Errorf("collision: %q and %q both encode to %q", prev, p[0], got)
		}
		seen[got] = p[0]
	}
}
