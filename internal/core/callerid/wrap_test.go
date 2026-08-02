package callerid_test

import (
	"context"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/core/callerid"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/peering"
	"github.com/qunerve/qunerve/internal/ports"
)

// capturingEngine records the metadata an invocation reached the inner
// engine with — what the broker path would have transmitted.
type capturingEngine struct {
	engine.Engine
	meta map[string]string
}

func (e *capturingEngine) Invoke(_ context.Context, _, _ string, _ []byte, metadata map[string]string) ([]byte, map[string]string, error) {
	e.meta = metadata
	return nil, nil, nil
}

// directRouter stands in for peer routing: it answers the invocation itself
// when routed is true, recording the metadata it was handed, and otherwise
// reports that no attempt was made so the call falls through to the broker.
type directRouter struct {
	routed bool
	meta   map[string]string
}

var _ ports.PeerRouter = (*directRouter)(nil)

func (r *directRouter) InvokeDirect(_ context.Context, _, _ string, _ []byte, metadata map[string]string) ([]byte, map[string]string, bool, error) {
	if !r.routed {
		return nil, nil, false, nil
	}
	r.meta = metadata
	return nil, nil, true, nil
}

// Signing an invocation produces an assertion the callee's own verifier
// accepts, naming the signing node and the declared caller service.
func TestSignedInvocationVerifiesAtTheCallee(t *testing.T) {
	d := newSigningDomain(t)
	inner := &capturingEngine{}
	signed := callerid.WrapEngine(inner, d.signer)

	meta := engine.DeclareCaller(map[string]string{"app": "v"}, "orders")
	if _, _, err := signed.Invoke(context.Background(), "inventory", "Reserve", []byte("sku"), meta); err != nil {
		t.Fatalf("Invoke: %v", err)
	}

	// The declaration is folded into the assertion, not forwarded beside it.
	if _, ok := inner.meta[engine.MetaCallerService]; ok {
		t.Error("the declared caller service travelled as its own metadata key")
	}
	if inner.meta["app"] != "v" {
		t.Errorf("application metadata was lost: %v", inner.meta)
	}

	identity, err := d.verifier.Verify(inner.meta[engine.MetaCaller], engine.CallerCall{
		InvocationID:  inner.meta[engine.MetaInvocation],
		CalleeService: "inventory",
		Method:        "Reserve",
		Payload:       []byte("sku"),
	}, "api")
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if identity.NodeID != "api" || identity.ServiceName != "orders" {
		t.Errorf("identity = %+v, want {api orders}", identity)
	}
}

// The same logical call carries the same identity whether it routes directly
// to a peer or falls back to the broker. Signing sits outside the router
// decorator precisely so this cannot depend on routing.
func TestBothRoutesCarryAnAssertion(t *testing.T) {
	d := newSigningDomain(t)

	assertions := map[string]string{}
	invocations := map[string]string{}
	for _, route := range []string{"direct", "broker"} {
		inner := &capturingEngine{}
		router := &directRouter{routed: route == "direct"}
		// The composition order the runtime uses: signing outside routing.
		eng := callerid.WrapEngine(peering.WrapEngine(inner, router), d.signer)

		if _, _, err := eng.Invoke(context.Background(), "inventory", "Reserve", []byte("sku"), nil); err != nil {
			t.Fatalf("%s: Invoke: %v", route, err)
		}

		meta := inner.meta
		if route == "direct" {
			if inner.meta != nil {
				t.Fatalf("direct route fell through to the inner engine")
			}
			meta = router.meta
		}
		if meta[engine.MetaCaller] == "" {
			t.Fatalf("%s route carried no assertion", route)
		}
		assertions[route] = meta[engine.MetaCaller]
		invocations[route] = meta[engine.MetaInvocation]
	}

	for _, route := range []string{"direct", "broker"} {
		identity, err := d.verifier.Verify(assertions[route], engine.CallerCall{
			InvocationID:  invocations[route],
			CalleeService: "inventory",
			Method:        "Reserve",
			Payload:       []byte("sku"),
		}, "")
		if err != nil {
			t.Fatalf("%s route: Verify: %v", route, err)
		}
		if identity.NodeID != "api" {
			t.Errorf("%s route: node = %q, want api", route, identity.NodeID)
		}
	}
	if invocations["direct"] == invocations["broker"] {
		t.Error("two separate calls were assigned the same invocation ID")
	}
}

// signingDomain is one authority with a signer and the verifier that checks
// what it produces.
type signingDomain struct {
	signer   *callerid.Signer
	verifier engine.CallerVerifier
}

func newSigningDomain(t *testing.T) signingDomain {
	t.Helper()
	ca, pool := testAuthority(t)
	cert := testIdentity(t, ca, "api")

	signer, err := callerid.NewSigner("api", cert)
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	verifier, err := callerid.NewVerifier(pool, time.Minute)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return signingDomain{signer: signer, verifier: callerid.EngineVerifier(verifier)}
}
