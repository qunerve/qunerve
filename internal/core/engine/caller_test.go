package engine

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/qunerve/qunerve/internal/ports"
)

// stubVerifier accepts one assertion value and reports the identity it
// stands for, recording the call it was asked to check.
type stubVerifier struct {
	accept   string
	identity CallerIdentity
	seen     CallerCall
	seenPeer string
}

func (v *stubVerifier) Verify(assertion string, call CallerCall, peerNodeID string) (CallerIdentity, error) {
	v.seen = call
	v.seenPeer = peerNodeID
	if assertion != v.accept {
		return CallerIdentity{}, fmt.Errorf("assertion %q does not verify", assertion)
	}
	return v.identity, nil
}

// engineWithVerification builds an engine that checks caller assertions, and
// a serving session for it.
func engineWithVerification(t *testing.T, v CallerVerifier, required bool) (Engine, *ServeSession) {
	t.Helper()
	b, s := newFakeBroker(), newFakeState()
	e := NewEngine(b, s, WithCallerVerification(v, required))
	session, err := e.Register(context.Background(), "inventory")
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	t.Cleanup(func() { session.Close() }) //nolint:errcheck // idempotent teardown
	return e, session
}

// serveCaller answers every invocation with the caller the runtime
// established for it, so a test can observe what reached the application.
func serveCaller(t *testing.T, session *ServeSession, seen chan<- Invocation) {
	t.Helper()
	go func() {
		for inv := range session.Invocations() {
			seen <- inv
			session.Complete(inv.ID, InvocationReply{Payload: []byte("ok")}) //nolint:errcheck
		}
	}()
}

func TestDeliverEstablishesCaller(t *testing.T) {
	v := &stubVerifier{accept: "good", identity: CallerIdentity{NodeID: "api", ServiceName: "orders"}}
	e, session := engineWithVerification(t, v, false)
	seen := make(chan Invocation, 1)
	serveCaller(t, session, seen)

	_, _, err := e.DispatchLocal(context.Background(), "inventory", "Reserve", []byte("sku"),
		map[string]string{MetaCaller: "good", MetaInvocation: "inv-1"}, &PeerCall{NodeID: "api", InvocationID: "inv-1"})
	if err != nil {
		t.Fatalf("DispatchLocal: %v", err)
	}

	inv := <-seen
	if !inv.Caller.Verified || inv.Caller.NodeID != "api" || inv.Caller.ServiceName != "orders" {
		t.Errorf("caller = %+v, want verified {api orders}", inv.Caller)
	}
	if inv.CallerInvocationID != "inv-1" {
		t.Errorf("caller invocation ID = %q, want inv-1", inv.CallerInvocationID)
	}
	// The verifier must be asked about the call actually being delivered.
	want := CallerCall{InvocationID: "inv-1", CalleeService: "inventory", Method: "Reserve", Payload: []byte("sku")}
	if v.seen.InvocationID != want.InvocationID || v.seen.CalleeService != want.CalleeService ||
		v.seen.Method != want.Method || string(v.seen.Payload) != string(want.Payload) {
		t.Errorf("verified call = %+v, want %+v", v.seen, want)
	}
	if v.seenPeer != "api" {
		t.Errorf("peer node = %q, want api", v.seenPeer)
	}
}

// The callee generates its own invocation ID regardless of what the caller
// assigned: the caller's value keys nothing here, so it cannot collide with
// an invocation already in flight.
func TestDeliverKeepsCalleeInvocationIDLocal(t *testing.T) {
	v := &stubVerifier{accept: "good", identity: CallerIdentity{NodeID: "api"}}
	e, session := engineWithVerification(t, v, false)
	seen := make(chan Invocation, 2)
	serveCaller(t, session, seen)

	meta := map[string]string{MetaCaller: "good", MetaInvocation: "shared"}
	for range 2 {
		if _, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil, meta, nil); err != nil {
			t.Fatalf("DispatchLocal: %v", err)
		}
	}

	first, second := <-seen, <-seen
	if first.ID == second.ID {
		t.Errorf("two invocations share callee ID %q", first.ID)
	}
	if first.CallerInvocationID != "shared" || second.CallerInvocationID != "shared" {
		t.Errorf("caller IDs = %q, %q, want both shared", first.CallerInvocationID, second.CallerInvocationID)
	}
}

func TestDeliverRejectsInvalidAssertion(t *testing.T) {
	v := &stubVerifier{accept: "good"}
	e, session := engineWithVerification(t, v, false)
	serveCaller(t, session, make(chan Invocation, 1))

	_, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil,
		map[string]string{MetaCaller: "forged"}, nil)
	if !errors.Is(err, ErrCallerUnverified) {
		t.Fatalf("err = %v, want ErrCallerUnverified", err)
	}
}

// A peer naming one invocation in its request while binding another in its
// assertion is refused: one of the two would otherwise be delivered while the
// rest of the system correlates on the other.
func TestDeliverRejectsMismatchedPeerInvocationID(t *testing.T) {
	v := &stubVerifier{accept: "good", identity: CallerIdentity{NodeID: "api"}}
	e, session := engineWithVerification(t, v, false)
	serveCaller(t, session, make(chan Invocation, 1))

	_, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil,
		map[string]string{MetaCaller: "good", MetaInvocation: "inv-1"}, &PeerCall{NodeID: "api", InvocationID: "inv-2"})
	if !errors.Is(err, ErrCallerUnverified) {
		t.Fatalf("err = %v, want ErrCallerUnverified", err)
	}
}

func TestAbsentAssertionByMode(t *testing.T) {
	t.Run("permissive delivers unverified", func(t *testing.T) {
		v := &stubVerifier{accept: "good"}
		e, session := engineWithVerification(t, v, false)
		seen := make(chan Invocation, 1)
		serveCaller(t, session, seen)

		if _, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil, nil, nil); err != nil {
			t.Fatalf("DispatchLocal: %v", err)
		}
		inv := <-seen
		if inv.Caller.Verified || inv.Caller.NodeID != "" || inv.Caller.ServiceName != "" {
			t.Errorf("caller = %+v, want the unverified zero value", inv.Caller)
		}
	})

	t.Run("required refuses", func(t *testing.T) {
		v := &stubVerifier{accept: "good"}
		e, session := engineWithVerification(t, v, true)
		serveCaller(t, session, make(chan Invocation, 1))

		_, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil, nil, nil)
		if !errors.Is(err, ErrCallerUnverified) {
			t.Fatalf("err = %v, want ErrCallerUnverified", err)
		}
	})
}

// An application cannot manufacture a verified caller by writing metadata:
// the keys carrying identity are reserved, so what it writes is checked as an
// assertion — and fails — rather than believed.
func TestApplicationMetadataCannotForgeCaller(t *testing.T) {
	v := &stubVerifier{accept: "good", identity: CallerIdentity{NodeID: "api", ServiceName: "orders"}}
	e, session := engineWithVerification(t, v, false)
	seen := make(chan Invocation, 1)
	serveCaller(t, session, seen)

	forged := map[string]string{
		MetaCaller:        "not-a-real-assertion",
		MetaInvocation:    "inv-1",
		MetaCallerService: "billing",
	}
	if _, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil, forged, nil); !errors.Is(err, ErrCallerUnverified) {
		t.Fatalf("err = %v, want ErrCallerUnverified", err)
	}
}

// Reserved metadata never reaches application code, including the keys this
// change adds.
func TestReservedCallerMetadataIsStripped(t *testing.T) {
	v := &stubVerifier{accept: "good", identity: CallerIdentity{NodeID: "api"}}
	e, session := engineWithVerification(t, v, false)
	seen := make(chan Invocation, 1)
	serveCaller(t, session, seen)

	meta := map[string]string{
		MetaCaller:        "good",
		MetaInvocation:    "inv-1",
		MetaCallerService: "orders",
		"app-key":         "kept",
	}
	if _, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil, meta, nil); err != nil {
		t.Fatalf("DispatchLocal: %v", err)
	}

	inv := <-seen
	for _, k := range []string{MetaCaller, MetaInvocation, MetaCallerService} {
		if _, ok := inv.Metadata[k]; ok {
			t.Errorf("reserved key %q reached the application", k)
		}
	}
	if inv.Metadata["app-key"] != "kept" {
		t.Errorf("application metadata = %v, want app-key preserved", inv.Metadata)
	}
}

// An assertion arriving at a runtime with no verifier is refused rather than
// quietly delivered as though the caller had sent none.
func TestAssertionWithoutVerifierIsRefused(t *testing.T) {
	e, _, _ := newEngine()
	ctx := context.Background()
	session, err := e.Register(ctx, "inventory")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close() //nolint:errcheck
	serveCaller(t, session, make(chan Invocation, 1))

	_, _, err = e.DispatchLocal(ctx, "inventory", "m", nil, map[string]string{MetaCaller: "x"}, nil)
	if !errors.Is(err, ErrCallerUnverified) {
		t.Fatalf("err = %v, want ErrCallerUnverified", err)
	}
}

// The broker path funnels through the same verification, and encodes a
// refusal as the denial the caller already understands.
func TestBrokerPathVerifiesAndRefuses(t *testing.T) {
	v := &stubVerifier{accept: "good", identity: CallerIdentity{NodeID: "api", ServiceName: "orders"}}
	b, s := newFakeBroker(), newFakeState()
	e := NewEngine(b, s, WithCallerVerification(v, false))
	ctx := context.Background()
	session, err := e.Register(ctx, "inventory")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close() //nolint:errcheck
	seen := make(chan Invocation, 1)
	serveCaller(t, session, seen)

	reply, err := session.dispatch(&ports.BrokerMessage{
		Payload:  []byte("sku"),
		Metadata: map[string]string{metaMethod: "Reserve", MetaCaller: "good", MetaInvocation: "inv-1"},
	})
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if reply.Metadata[metaDenied] != "" {
		t.Fatalf("a good assertion was denied: %v", reply.Metadata)
	}
	if inv := <-seen; !inv.Caller.Verified || inv.Caller.NodeID != "api" {
		t.Errorf("caller = %+v, want verified api", inv.Caller)
	}

	denied, err := session.dispatch(&ports.BrokerMessage{
		Metadata: map[string]string{metaMethod: "Reserve", MetaCaller: "forged"},
	})
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if denied.Metadata[metaDenied] == "" {
		t.Errorf("a forged assertion was not denied: %v", denied.Metadata)
	}
}

func TestDeclareCallerOverwritesApplicationValue(t *testing.T) {
	in := map[string]string{MetaCallerService: "billing", "app": "v"}
	out := DeclareCaller(in, "orders")

	if out[MetaCallerService] != "orders" {
		t.Errorf("declared service = %q, want orders", out[MetaCallerService])
	}
	if out["app"] != "v" {
		t.Errorf("application metadata was lost: %v", out)
	}
	if in[MetaCallerService] != "billing" {
		t.Errorf("input map was modified: %v", in)
	}
	if got := DeclareCaller(in, "")[MetaCallerService]; got != "" {
		t.Errorf("undeclared caller = %q, want empty", got)
	}
}

// A peer that names no invocation at all is refused rather than skipping the
// comparison: the peering request and the assertion must agree, and treating
// an absent value as "nothing to check" would let a peer opt out by omitting
// it.
func TestDeliverRejectsPeerNamingNoInvocation(t *testing.T) {
	v := &stubVerifier{accept: "good", identity: CallerIdentity{NodeID: "api"}}
	e, session := engineWithVerification(t, v, false)
	serveCaller(t, session, make(chan Invocation, 1))

	_, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil,
		map[string]string{MetaCaller: "good", MetaInvocation: "inv-1"},
		&PeerCall{NodeID: "api"})
	if !errors.Is(err, ErrCallerUnverified) {
		t.Fatalf("err = %v, want ErrCallerUnverified", err)
	}
}

// Metadata keys are case-insensitive across the wire, so a reserved key in
// another casing must not survive the entry point: after the broker
// normalizes it, it would collide with the runtime's own and let an
// application erase the assertion made on its behalf.
func TestDeclareCallerDropsReservedKeysInAnyCasing(t *testing.T) {
	out := DeclareCaller(map[string]string{
		"QUNERVE-CALLER":     "",
		"Qunerve-Invocation": "forged",
		"qunerve-method":     "Sneak",
		"app":                "v",
	}, "orders")

	for k := range out {
		if reservedKey(k) && k != MetaCallerService {
			t.Errorf("reserved key %q survived the entry point", k)
		}
	}
	if out["app"] != "v" {
		t.Errorf("application metadata was lost: %v", out)
	}
	if out[MetaCallerService] != "orders" {
		t.Errorf("declared service = %q, want orders", out[MetaCallerService])
	}
}

// The same holds on delivery: a remote sidecar chooses the casing it sends,
// so a reserved key in any casing must be stripped rather than handed to the
// application as its own metadata.
func TestStripReservedIsCaseInsensitive(t *testing.T) {
	out := stripReserved(map[string]string{
		"QUNERVE-CALLER": "x",
		"Qunerve-Method": "m",
		"app":            "v",
	})
	if len(out) != 1 || out["app"] != "v" {
		t.Errorf("stripped metadata = %v, want only app", out)
	}
}

// The caller-assigned invocation ID travels in metadata the caller controls,
// so it is exposed only beside an identity that was actually verified.
func TestCallerInvocationIDOnlyWithVerifiedCaller(t *testing.T) {
	v := &stubVerifier{accept: "good"}
	e, session := engineWithVerification(t, v, false)
	seen := make(chan Invocation, 1)
	serveCaller(t, session, seen)

	if _, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil,
		map[string]string{MetaInvocation: "claimed"}, nil); err != nil {
		t.Fatalf("DispatchLocal: %v", err)
	}
	if inv := <-seen; inv.CallerInvocationID != "" {
		t.Errorf("caller invocation ID = %q beside an unverified caller, want empty", inv.CallerInvocationID)
	}
}

// An assertion is refused whatever casing it arrives in. On the direct peer
// path metadata crosses unchanged, so the sending sidecar picks the casing; a
// present assertion read as absent would be admitted as unasserted, when
// permissive mode tolerates only genuine absence.
func TestForgedAssertionRefusedInAnyCasing(t *testing.T) {
	for _, key := range []string{"qunerve-caller", "QUNERVE-CALLER", "Qunerve-Caller"} {
		t.Run(key, func(t *testing.T) {
			v := &stubVerifier{accept: "good"}
			e, session := engineWithVerification(t, v, false)
			serveCaller(t, session, make(chan Invocation, 1))

			_, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil,
				map[string]string{key: "forged"}, nil)
			if !errors.Is(err, ErrCallerUnverified) {
				t.Fatalf("err = %v, want ErrCallerUnverified", err)
			}
		})
	}
}

// A valid assertion is honored in any casing too, and the invocation ID it
// binds is read the same way.
func TestValidAssertionAcceptedInAnyCasing(t *testing.T) {
	v := &stubVerifier{accept: "good", identity: CallerIdentity{NodeID: "api", ServiceName: "orders"}}
	e, session := engineWithVerification(t, v, false)
	seen := make(chan Invocation, 1)
	serveCaller(t, session, seen)

	_, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil,
		map[string]string{"QUNERVE-CALLER": "good", "Qunerve-Invocation": "inv-7"}, nil)
	if err != nil {
		t.Fatalf("DispatchLocal: %v", err)
	}
	inv := <-seen
	if !inv.Caller.Verified || inv.Caller.NodeID != "api" {
		t.Errorf("caller = %+v, want verified api", inv.Caller)
	}
	if inv.CallerInvocationID != "inv-7" {
		t.Errorf("caller invocation ID = %q, want inv-7", inv.CallerInvocationID)
	}
}

// Several spellings of the assertion key resolve to an arbitrary one, so the
// only property worth guaranteeing is that no combination yields a verified
// identity the caller was not entitled to: either a valid assertion is picked
// and verifies as itself, or a forged one is picked and the call is refused.
func TestMixedCasingNeverForgesAnIdentity(t *testing.T) {
	for range 20 {
		v := &stubVerifier{accept: "good", identity: CallerIdentity{NodeID: "api", ServiceName: "orders"}}
		e, session := engineWithVerification(t, v, false)
		seen := make(chan Invocation, 1)
		serveCaller(t, session, seen)

		_, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil, map[string]string{
			"QUNERVE-CALLER": "forged",
			"Qunerve-Caller": "also-forged",
		}, nil)
		if err == nil {
			if inv := <-seen; inv.Caller.Verified {
				t.Fatalf("a call carrying only forged assertions was delivered as verified: %+v", inv.Caller)
			}
			t.Fatal("a call carrying only forged assertions was admitted")
		}
		if !errors.Is(err, ErrCallerUnverified) {
			t.Fatalf("err = %v, want ErrCallerUnverified", err)
		}
	}
}

// The canonical spelling is what the runtime writes, so it must win over any
// variant a caller sends alongside it.
func TestCanonicalSpellingWinsOverVariants(t *testing.T) {
	v := &stubVerifier{accept: "good", identity: CallerIdentity{NodeID: "api"}}
	e, session := engineWithVerification(t, v, false)
	seen := make(chan Invocation, 1)
	serveCaller(t, session, seen)

	_, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil, map[string]string{
		MetaCaller:       "good",
		"QUNERVE-CALLER": "forged",
	}, nil)
	if err != nil {
		t.Fatalf("DispatchLocal: %v", err)
	}
	if inv := <-seen; !inv.Caller.Verified || inv.Caller.NodeID != "api" {
		t.Errorf("caller = %+v, want verified api", inv.Caller)
	}
}

// A key carrying an empty value is a statement that failed to be made, not a
// caller that made none. Permissive mode tolerates only genuine absence, so
// an empty assertion is refused rather than delivered as unasserted.
func TestEmptyAssertionValueIsPresentNotAbsent(t *testing.T) {
	for _, key := range []string{MetaCaller, "QUNERVE-CALLER"} {
		t.Run(key, func(t *testing.T) {
			v := &stubVerifier{accept: "good"}
			e, session := engineWithVerification(t, v, false)
			serveCaller(t, session, make(chan Invocation, 1))

			_, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil,
				map[string]string{key: ""}, nil)
			if !errors.Is(err, ErrCallerUnverified) {
				t.Fatalf("err = %v, want ErrCallerUnverified", err)
			}
		})
	}
}

// Metadata with no assertion key at all is genuine absence, which permissive
// mode admits — the distinction the case above turns on.
func TestTrulyAbsentAssertionIsAdmittedInPermissiveMode(t *testing.T) {
	v := &stubVerifier{accept: "good"}
	e, session := engineWithVerification(t, v, false)
	seen := make(chan Invocation, 1)
	serveCaller(t, session, seen)

	if _, _, err := e.DispatchLocal(context.Background(), "inventory", "m", nil,
		map[string]string{"app": "v"}, nil); err != nil {
		t.Fatalf("DispatchLocal: %v", err)
	}
	if inv := <-seen; inv.Caller.Verified {
		t.Errorf("caller = %+v, want unverified", inv.Caller)
	}
}
