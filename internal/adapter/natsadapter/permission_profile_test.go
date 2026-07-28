package natsadapter

import (
	"context"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/core/control"
	"github.com/qunerve/qunerve/internal/natsidentity"
	"github.com/qunerve/qunerve/internal/ports"
	"github.com/qunerve/qunerve/test/natstest"
)

// TestRuntimePermissionProfileExercisesEveryCapability proves
// natsidentity.RuntimePermissions()'s actual grant list, not a broader
// test-only permission set. It runs every adapter capability the profile
// is supposed to cover; a missing or wrong subject in the profile fails
// this test, not just a code review.
func TestRuntimePermissionProfileExercisesEveryCapability(t *testing.T) {
	tlsFix := natstest.GenerateTLSFixture(t)
	jwtFix := natstest.GenerateJWTFixture(t)
	url, _ := natstest.StartSecure(t, natstest.SecureOptions{TLS: tlsFix, JWT: jwtFix})
	creds := jwtFix.IssueUserCreds(t, natsidentity.RuntimePermissions())

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The events/state/routes/control resources are provisioned by a
	// separate operator credential — never by the runtime profile under
	// test here, which only ever opens/uses them.
	adminCreds := jwtFix.IssueUserCreds(t, jwt.Permissions{
		Pub: jwt.Permission{Allow: jwt.StringList{">"}},
		Sub: jwt.Permission{Allow: jwt.StringList{">"}},
	})
	admin := NewNatsAdapter(Options{CredentialsFile: adminCreds, ServerCAFile: tlsFix.CAFile})
	if err := admin.ConnectRaw(ctx, url); err != nil {
		t.Fatalf("admin ConnectRaw: %v", err)
	}
	defer admin.Close()
	if err := admin.ProvisionEventStream(ctx, ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionEventStream: %v", err)
	}
	if err := admin.ProvisionStateBucket(ctx, ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionStateBucket: %v", err)
	}
	if err := admin.ProvisionRoutesBucket(ctx, ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionRoutesBucket: %v", err)
	}
	if err := admin.ProvisionControlStore(ctx, ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}); err != nil {
		t.Fatalf("ProvisionControlStore: %v", err)
	}

	c := NewNatsAdapter(Options{CredentialsFile: creds, ServerCAFile: tlsFix.CAFile})
	if err := c.Connect(ctx, url); err != nil {
		t.Fatalf("Connect (open events stream + state + routes buckets): %v", err)
	}
	defer c.Close()

	t.Run("publish/subscribe durable", func(t *testing.T) {
		got := make(chan *ports.BrokerMessage, 1)
		sub, err := c.Subscribe(ctx, "perm.durable", "workers", func(m *ports.BrokerMessage) error {
			got <- m
			return nil
		})
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		defer sub.Unsubscribe()

		if err := c.Publish(ctx, "perm.durable", &ports.BrokerMessage{Payload: []byte("x")}); err != nil {
			t.Fatalf("Publish: %v", err)
		}
		select {
		case <-got:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for durable delivery")
		}
	})

	t.Run("publish/subscribe ephemeral", func(t *testing.T) {
		got := make(chan *ports.BrokerMessage, 1)
		sub, err := c.Subscribe(ctx, "perm.ephemeral", "", func(m *ports.BrokerMessage) error {
			got <- m
			return nil
		})
		if err != nil {
			t.Fatalf("Subscribe: %v", err)
		}
		defer sub.Unsubscribe()

		if err := c.Publish(ctx, "perm.ephemeral", &ports.BrokerMessage{Payload: []byte("x")}); err != nil {
			t.Fatalf("Publish: %v", err)
		}
		select {
		case <-got:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for ephemeral delivery")
		}
	})

	t.Run("request/respond", func(t *testing.T) {
		respond, err := c.Respond(ctx, "perm-service", "perm-service", func(req *ports.BrokerMessage) (*ports.BrokerMessage, error) {
			return &ports.BrokerMessage{Payload: append([]byte("echo:"), req.Payload...)}, nil
		})
		if err != nil {
			t.Fatalf("Respond: %v", err)
		}
		defer respond.Unsubscribe()

		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		reply, err := c.Request(reqCtx, "perm-service", &ports.BrokerMessage{Payload: []byte("hi")})
		if err != nil {
			t.Fatalf("Request: %v", err)
		}
		if string(reply.Payload) != "echo:hi" {
			t.Errorf("reply = %q", reply.Payload)
		}
	})

	t.Run("state get/set/delete", func(t *testing.T) {
		store := c.StateStore()
		rev, err := store.Set(ctx, &ports.StateItem{Key: "perm:key", Value: []byte("v1")})
		if err != nil {
			t.Fatalf("Set: %v", err)
		}
		val, gotRev, err := store.Get(ctx, "perm:key")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if string(val) != "v1" || gotRev != rev {
			t.Fatalf("Get = (%s, %d), want (v1, %d)", val, gotRev, rev)
		}
		if _, err := store.Set(ctx, &ports.StateItem{Key: "perm:key", Value: []byte("v2"), ExpectedVersion: rev}); err != nil {
			t.Fatalf("CAS Set: %v", err)
		}
		if err := store.Delete(ctx, "perm:key"); err != nil {
			t.Fatalf("Delete: %v", err)
		}
	})

	t.Run("route announce/retract/watch", func(t *testing.T) {
		registry, err := c.EndpointRegistry(ctx)
		if err != nil {
			t.Fatalf("EndpointRegistry: %v", err)
		}
		events := make(chan ports.EndpointEvent, 4)
		watch, err := registry.Watch(ctx, func(ev ports.EndpointEvent) { events <- ev })
		if err != nil {
			t.Fatalf("Watch: %v", err)
		}
		defer watch.Unsubscribe()

		if err := registry.Announce(ctx, ports.PeerEndpoint{ServiceName: "perm-svc", InstanceID: "inst-1", Address: "127.0.0.1:1", Generation: 1}); err != nil {
			t.Fatalf("Announce: %v", err)
		}
		select {
		case <-events:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for announce event")
		}

		if err := registry.Retract(ctx, "perm-svc", "inst-1"); err != nil {
			t.Fatalf("Retract: %v", err)
		}
	})

	t.Run("control open/get/watch, read-only", func(t *testing.T) {
		kv, err := c.OpenControlStore(ctx)
		if err != nil {
			t.Fatalf("OpenControlStore: %v", err)
		}

		rev, err := admin.js.KeyValue(ctx, controlBucketName)
		if err != nil {
			t.Fatalf("admin KeyValue: %v", err)
		}
		if _, err := rev.Put(ctx, "perm.control.key", []byte(`{"disabled":true}`)); err != nil {
			t.Fatalf("admin seed Put: %v", err)
		}

		entry, err := kv.Get(ctx, "perm.control.key")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if string(entry.Value()) != `{"disabled":true}` {
			t.Fatalf("Get value = %q", entry.Value())
		}

		watcher, err := kv.Watch(ctx, "perm.control.>")
		if err != nil {
			t.Fatalf("Watch: %v", err)
		}
		defer watcher.Stop()
		select {
		case <-watcher.Updates():
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for the initial snapshot")
		}

		if _, err := kv.Put(ctx, "perm.control.key", []byte(`{"disabled":false}`)); err == nil {
			t.Fatal("Put() = nil error, want a permission violation for a read/watch-only runtime credential")
		}
	})

	t.Run("control status/audit publish", func(t *testing.T) {
		// The control bucket was already provisioned once, above, and
		// persists for the rest of this test — no need to re-provision.
		// A fresh, independent deadline, not the outer ctx: earlier
		// subtests can consume most of that shared 10s budget by the time
		// this one runs, which is a timing accident unrelated to what
		// this subtest itself is verifying.
		reportCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		reporter := control.NewStatusReporter(NewStatusPublisher(c.JetStream()), "perm-node", "perm-instance")
		if err := reporter.Report(reportCtx, control.StatusEvent{Status: "ready"}); err != nil {
			t.Fatalf("Report: %v — the runtime credential must be able to publish its own status/audit events", err)
		}
	})
}
