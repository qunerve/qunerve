package broker

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/natsnames"
	"github.com/qunerve/qunerve/internal/project"
	"github.com/qunerve/qunerve/internal/security/layout"
	"github.com/qunerve/qunerve/internal/security/workspace"
	"github.com/qunerve/qunerve/test/natstest"
)

// assertResourcesProvisioned connects anonymously and confirms all five
// deployment resources exist and are of the expected type — proof
// Bootstrap actually created them, not merely that it returned nil.
func assertResourcesProvisioned(t *testing.T, url string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("jetstream: %v", err)
	}

	if _, err := js.Stream(ctx, natsnames.EventStreamName); err != nil {
		t.Errorf("%s stream not provisioned: %v", natsnames.EventStreamName, err)
	}
	if _, err := js.KeyValue(ctx, natsnames.StateBucketName); err != nil {
		t.Errorf("%s bucket not provisioned: %v", natsnames.StateBucketName, err)
	}
	if _, err := js.KeyValue(ctx, natsnames.RoutesBucketName); err != nil {
		t.Errorf("%s bucket not provisioned: %v", natsnames.RoutesBucketName, err)
	}
	if _, err := js.KeyValue(ctx, natsnames.ControlBucketName); err != nil {
		t.Errorf("%s bucket not provisioned: %v", natsnames.ControlBucketName, err)
	}
	if _, err := js.Stream(ctx, natsnames.ControlStatusStreamName); err != nil {
		t.Errorf("%s stream not provisioned: %v", natsnames.ControlStatusStreamName, err)
	}
}

// TestBootstrapProvisionsAllFiveResourcesInsecure proves Bootstrap
// actually creates every deployment resource against a live,
// unprovisioned server under security: none — not just that it returns
// no error.
func TestBootstrapProvisionsAllFiveResourcesInsecure(t *testing.T) {
	url := natstest.StartUnprovisioned(t)
	snap := project.BrokerRenderSnapshot{Insecure: true, ClientURL: url}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := Bootstrap(ctx, snap); err != nil {
		t.Fatalf("Bootstrap: %v", err)
	}

	assertResourcesProvisioned(t, url)
}

// TestBootstrapIsIdempotent proves a second Bootstrap call against
// resources the first call already created succeeds — resource
// bootstrap must be safe on every broker start, not only ever work once.
func TestBootstrapIsIdempotent(t *testing.T) {
	url := natstest.StartUnprovisioned(t)
	snap := project.BrokerRenderSnapshot{Insecure: true, ClientURL: url}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := Bootstrap(ctx, snap); err != nil {
		t.Fatalf("first Bootstrap: %v", err)
	}
	if err := Bootstrap(ctx, snap); err != nil {
		t.Fatalf("second Bootstrap: %v, want idempotent success", err)
	}

	assertResourcesProvisioned(t, url)
}

// TestBootstrapRefusesIncompatibleExistingStream proves an existing
// QUNERVE_EVENTS stream whose storage type disagrees with the one
// Bootstrap requests — a real, server-enforced incompatibility, not a
// contrived local check — fails startup instead of silently being
// destructively recreated. nats-server itself refuses a storage-type
// change through a stream update, which is exactly the "never deletes,
// purges, or destructively recreates existing data" contract Bootstrap
// must honor.
func TestBootstrapRefusesIncompatibleExistingStream(t *testing.T) {
	url := natstest.StartUnprovisioned(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nc, err := nats.Connect(url)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("jetstream: %v", err)
	}
	if _, err := js.CreateStream(ctx, jetstream.StreamConfig{
		Name:     natsnames.EventStreamName,
		Subjects: []string{natsnames.EventStreamFilter},
		Storage:  jetstream.MemoryStorage,
		Replicas: 1,
	}); err != nil {
		t.Fatalf("pre-create incompatible stream: %v", err)
	}

	snap := project.BrokerRenderSnapshot{Insecure: true, ClientURL: url}
	if err := Bootstrap(ctx, snap); err == nil {
		t.Fatal("Bootstrap succeeded despite an incompatible (storage-type mismatched) existing stream, want error")
	}

	info, err := js.Stream(ctx, natsnames.EventStreamName)
	if err != nil {
		t.Fatalf("stream disappeared after a failed Bootstrap: %v", err)
	}
	if info.CachedInfo().Config.Storage != jetstream.MemoryStorage {
		t.Fatal("Bootstrap destructively recreated the incompatible stream instead of refusing it")
	}
}

// TestBootstrapOptionsInsecureIsAnonymous proves bootstrapOptions returns a
// zero Options (no credential, no TLS) for an insecure snapshot, rather
// than accidentally carrying over some default.
func TestBootstrapOptionsInsecureIsAnonymous(t *testing.T) {
	got := bootstrapOptions(project.BrokerRenderSnapshot{Insecure: true, Root: "/should/be/ignored"})
	if got.CredentialsFile != "" || got.ServerCAFile != "" || got.RequireClientAuth {
		t.Fatalf("bootstrapOptions(insecure) = %+v, want a zero value", got)
	}
}

// TestBootstrapOptionsRequiredResolvesBootstrapCredentialAndCA proves the
// required-mode path resolves exactly the bootstrap credential and server
// CA from root through internal/security/layout — the real accessor, not a
// hand-assembled path — and never enables client auth when the domain's
// policy does not require it.
func TestBootstrapOptionsRequiredResolvesBootstrapCredentialAndCA(t *testing.T) {
	root := filepath.Join("some", "deployment", "root")
	dep := layout.NewDeployment(root)

	got := bootstrapOptions(project.BrokerRenderSnapshot{
		Insecure:           false,
		Root:               root,
		ClientAuthRequired: false,
	})
	if got.CredentialsFile != dep.BootstrapCreds() {
		t.Errorf("CredentialsFile = %q, want %q", got.CredentialsFile, dep.BootstrapCreds())
	}
	if got.ServerCAFile != dep.TrustCA() {
		t.Errorf("ServerCAFile = %q, want %q", got.ServerCAFile, dep.TrustCA())
	}
	if got.RequireClientAuth {
		t.Error("RequireClientAuth = true, want false when the domain does not require client auth")
	}
	if got.ClientCertFile != "" || got.ClientKeyFile != "" {
		t.Errorf("ClientCertFile/ClientKeyFile = %q/%q, want empty when client auth is not required", got.ClientCertFile, got.ClientKeyFile)
	}
}

// TestBootstrapOptionsRequiredWithClientAuthResolvesBootstrapKeypair proves
// that when the domain's policy requires client authentication,
// bootstrapOptions additionally resolves the bootstrap client keypair —
// and only then, exactly when that policy requires broker client
// authentication.
func TestBootstrapOptionsRequiredWithClientAuthResolvesBootstrapKeypair(t *testing.T) {
	root := filepath.Join("some", "deployment", "root")
	dep := layout.NewDeployment(root)
	kp := dep.BootstrapKeypair()

	got := bootstrapOptions(project.BrokerRenderSnapshot{
		Insecure:           false,
		Root:               root,
		ClientAuthRequired: true,
	})
	if !got.RequireClientAuth {
		t.Fatal("RequireClientAuth = false, want true when the domain requires client auth")
	}
	if got.ClientCertFile != kp.Cert() {
		t.Errorf("ClientCertFile = %q, want %q", got.ClientCertFile, kp.Cert())
	}
	if got.ClientKeyFile != kp.Key() {
		t.Errorf("ClientKeyFile = %q, want %q", got.ClientKeyFile, kp.Key())
	}
}

// TestBootstrapOptionsNeverReadsBootstrapKeypairWhenPolicyAllowsNone is a
// second angle on the same guarantee: building a real domain through
// internal/security/workspace with ClientAuthRequired: false proves no
// bootstrap keypair directory even exists on disk, and bootstrapOptions
// still succeeds without ever needing one — the check above proves the
// struct fields are right, this proves there is nothing on disk for a
// wrongly-set RequireClientAuth to have silently opened anyway.
func TestBootstrapOptionsNeverReadsBootstrapKeypairWhenPolicyAllowsNone(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy()) // ClientAuthRequired: false
	depRoot := filepath.Join(f.domain, "deployment")
	dep := layout.NewDeployment(depRoot)

	if _, err := os.Stat(dep.BootstrapKeypair().Dir()); err == nil {
		t.Fatal("bootstrap keypair directory exists despite ClientAuthRequired: false")
	}

	got := bootstrapOptions(project.BrokerRenderSnapshot{Insecure: false, Root: depRoot, ClientAuthRequired: false})
	if got.RequireClientAuth {
		t.Fatal("RequireClientAuth = true for a policy that never generated a bootstrap keypair")
	}
}
