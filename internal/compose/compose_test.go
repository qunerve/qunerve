package compose

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/adapter/natsadapter"
	"github.com/qunerve/qunerve/internal/project"
	"github.com/qunerve/qunerve/internal/tracing"
	"github.com/qunerve/qunerve/test/natstest"
)

func mustLoadCAPool(t *testing.T, caFile string) *x509.CertPool {
	t.Helper()
	pem, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatalf("parse CA file %s", caFile)
	}
	return pool
}

// TestNewRuntimeSecureNATS proves the actual wiring in NewRuntime: that
// cfg.NATSCredentials / cfg.ServerCA / cfg.ClientCertificate are mapped
// into natsadapter.Options correctly, not just that each piece works in
// isolation.
func TestNewRuntimeSecureNATS(t *testing.T) {
	tlsFix := natstest.GenerateTLSFixture(t)
	jwtFix := natstest.GenerateJWTFixture(t)
	url, _ := natstest.StartSecure(t, natstest.SecureOptions{
		TLS:               tlsFix,
		JWT:               jwtFix,
		RequireClientAuth: true,
	})
	creds := jwtFix.IssueUserCreds(t, jwt.Permissions{
		Pub: jwt.Permission{Allow: jwt.StringList{">"}},
		Sub: jwt.Permission{Allow: jwt.StringList{">"}},
	})

	// Control-plane activation is mandatory, so NewRuntime needs a
	// provisioned qunerve-control bucket even here — provisioned through
	// the same secured connection the runtime itself will use, since this
	// fixture has no separate bootstrap credential.
	admin := natsadapter.NewNatsAdapter(natsadapter.Options{
		CredentialsFile:   creds,
		ServerCAFile:      tlsFix.CAFile,
		RequireClientAuth: true,
		ClientCertFile:    tlsFix.ClientCertFile,
		ClientKeyFile:     tlsFix.ClientKeyFile,
	})
	provisionCtx, provisionCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer provisionCancel()
	if err := admin.ConnectRaw(provisionCtx, url); err != nil {
		t.Fatalf("admin ConnectRaw: %v", err)
	}
	if err := admin.ProvisionEventStream(provisionCtx, natsadapter.ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionEventStream: %v", err)
	}
	if err := admin.ProvisionStateBucket(provisionCtx, natsadapter.ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionStateBucket: %v", err)
	}
	if err := admin.ProvisionRoutesBucket(provisionCtx, natsadapter.ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionRoutesBucket: %v", err)
	}
	if err := admin.ProvisionControlStore(provisionCtx, natsadapter.ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionControlStore: %v", err)
	}
	admin.Close()

	credsBytes, err := os.ReadFile(creds)
	if err != nil {
		t.Fatal(err)
	}
	clientCert, err := tls.LoadX509KeyPair(tlsFix.ClientCertFile, tlsFix.ClientKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &project.RuntimeConfig{
		NodeID:              "test-node",
		BrokerType:          "nats",
		BrokerURL:           url,
		ConnectionTimeoutMs: 5000,
		NATSCredentials:     credsBytes,
		ServerCA:            mustLoadCAPool(t, tlsFix.CAFile),
		ClientCertificate:   &clientCert,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rt, err := NewRuntime(ctx, cfg, tracing.Identity{NodeID: cfg.NodeID})
	if err != nil {
		t.Fatalf("NewRuntime: %v", err)
	}
	defer rt.Close()
}

// TestNewRuntimeControlStartupFailureDoesNotLeakReporterWorker proves a
// failed control-plane startup still releases the reconciler's background
// status-report worker through unwind — Start launches that worker
// unconditionally, before its first watch attempt (so a startup failure's
// own "unreachable" event is still delivered), so unwind must reach it via
// rt.reconciler even when Start itself is what failed, not just when
// OpenControlStore fails before a reconciler ever exists. Left unfixed,
// an embedded caller that catches this error and keeps running — unlike
// the daemon, which typically exits on a fatal startup error — leaks that
// worker goroutine for the life of the process.
func TestNewRuntimeControlStartupFailureDoesNotLeakReporterWorker(t *testing.T) {
	url := natstest.Start(t)

	admin := natsadapter.NewNatsAdapter(natsadapter.Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := admin.Connect(ctx, url); err != nil {
		t.Fatalf("admin Connect: %v", err)
	}
	defer admin.Close()
	if err := admin.ProvisionControlStore(ctx, natsadapter.ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionControlStore: %v", err)
	}
	kv, err := admin.OpenControlStore(ctx)
	if err != nil {
		t.Fatalf("OpenControlStore: %v", err)
	}
	// A malformed entry makes OpenControlStore succeed but Start itself
	// fail: replay is transactional and never publishes a candidate
	// containing an entry that doesn't decode, so this exhausts
	// the startup retry budget below and returns an error from Start —
	// exactly the code path this test needs, distinct from
	// OpenControlStore failing before any reconciler is even constructed.
	if _, err := kv.Put(ctx, "block.global", []byte("not json")); err != nil {
		t.Fatalf("seed malformed value: %v", err)
	}

	cfg := &project.RuntimeConfig{
		NodeID:              "leak-test-node",
		BrokerType:          "nats",
		BrokerURL:           url,
		ConnectionTimeoutMs: 5000,
	}

	before := runtime.NumGoroutine()

	// The invocation-block feature's retry defaults (invocationblock.
	// DefaultRetryConfig) retry forever with no deadline — Start only
	// returns once this context is done, not once a retry budget is
	// exhausted. A short timeout is enough: the seeded malformed value
	// guarantees every attempt fails, so this just needs to observe
	// ctx.Done() on the first retry wait, not wait out a real budget.
	runCtx, runCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer runCancel()
	_, err = NewRuntime(runCtx, cfg, tracing.Identity{NodeID: cfg.NodeID})
	if err == nil {
		t.Fatal("NewRuntime() = nil error, want a failure: a malformed replay entry must never let Start succeed")
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		runtime.GC()
		if got := runtime.NumGoroutine(); got <= before+1 { // small tolerance for scheduler/test noise
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine count did not settle after a failed NewRuntime: before=%d, after=%d", before, runtime.NumGoroutine())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A sidecar told to require caller assertions, in a deployment that issues no
// identities, cannot sign its own calls and cannot verify anyone else's.
// Starting anyway would leave it refusing every inbound call while emitting
// outbound ones no callee can attribute, so it refuses to start at all — and
// says which of the two settings is unsatisfiable.
func TestNewRuntimeRefusesRequiredCallerIdentityWithoutMaterial(t *testing.T) {
	url := natstest.StartWithControlPlane(t)

	_, err := NewRuntime(context.Background(), &project.RuntimeConfig{
		NodeID:                "node-a",
		BrokerType:            "nats",
		BrokerURL:             url,
		ConnectionTimeoutMs:   5000,
		RequireCallerIdentity: true,
	}, tracing.Identity{NodeID: "node-a"})
	if err == nil {
		t.Fatal("NewRuntime started with caller identity required but no identity material")
	}
	if !strings.Contains(err.Error(), "caller identity") {
		t.Errorf("error does not name the unsatisfiable setting: %v", err)
	}
}
