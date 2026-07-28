package broker

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	brokerv1 "github.com/qunerve/qunerve/api/broker/v1"
)

// startHealthServer starts a real HealthServer at a socket path under
// t.TempDir(), waits for it to actually bind, and returns it along with a
// dialed client — mirroring cmd/qunerve/project's own
// startFakeControlErr/dialSidecarControl pattern for the sidecar control
// socket.
func startHealthServer(t *testing.T, identity Identity) (*HealthServer, brokerv1.BrokerControlClient) {
	t.Helper()
	// A short, fixed-length prefix rather than t.TempDir() directly: the
	// Unix domain socket path length limit (macOS's sun_path) is easy to
	// exceed once a deeply nested test name is embedded in the path — the
	// same workaround test/e2e and cmd/qunerve/project's own control-socket
	// tests already use.
	dir, err := os.MkdirTemp("/tmp", "qbrokerhealth")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socketPath := filepath.Join(dir, "control.sock")

	h := NewHealthServer(socketPath, identity)
	go h.Start() //nolint:errcheck // Close drains it in cleanup
	t.Cleanup(h.Close)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(socketPath); err != nil {
		t.Fatalf("HealthServer never bound %s: %v", socketPath, err)
	}

	conn, err := DialControlSocket(socketPath)
	if err != nil {
		t.Fatalf("DialControlSocket: %v", err)
	}
	t.Cleanup(func() { conn.Close() })

	return h, brokerv1.NewBrokerControlClient(conn)
}

func testIdentity() Identity {
	return Identity{
		ServiceKind:                "broker",
		PID:                        12345,
		LaunchIdentifier:           "launch-abc",
		ConfigDigest:               "digest-xyz",
		DeploymentSecurityIdentity: "deployment-123",
	}
}

// wrongIdentity differs from testIdentity in exactly one field
// (LaunchIdentifier) — enough to prove the comparison is not vacuously
// true, without needing a separate case per field (verifyRegistrationMatch
// and DeregisterIfMatches's own tests already cover per-field
// discrimination for the analogous cliprocess comparison).
func wrongIdentity() *brokerv1.Identity {
	id := testIdentity()
	id.LaunchIdentifier = "someone-elses-launch"
	return id.proto()
}

func TestHealthServerHandshakeReturnsItsOwnIdentity(t *testing.T) {
	_, client := startHealthServer(t, testIdentity())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := client.Handshake(ctx, &brokerv1.HandshakeRequest{Identity: testIdentity().proto()})
	if err != nil {
		t.Fatalf("Handshake() = %v, want success", err)
	}
	want := testIdentity()
	got := resp.Identity
	if got.ServiceKind != want.ServiceKind || got.Pid != want.PID || got.LaunchIdentifier != want.LaunchIdentifier ||
		got.ConfigDigest != want.ConfigDigest || got.DeploymentSecurityIdentity != want.DeploymentSecurityIdentity {
		t.Fatalf("Handshake().Identity = %+v, want %+v", got, want)
	}
}

// TestRPCsRejectMismatchedIdentity proves every RPC — including
// Handshake, whose whole purpose is this comparison — refuses a request
// whose Identity does not name this exact launch, before performing the
// operation: a caller dialing this socket after it has been reused by a
// different launch (the path is stable; what answers on it is not) must
// not be able to read status, mutate resource state, or trigger shutdown
// for a launch it never actually recorded starting.
func TestRPCsRejectMismatchedIdentity(t *testing.T) {
	h, client := startHealthServer(t, testIdentity())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	if _, err := client.Handshake(ctx, &brokerv1.HandshakeRequest{Identity: wrongIdentity()}); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("Handshake() with mismatched identity: code = %v, want FailedPrecondition", status.Code(err))
	}
	if _, err := client.Status(ctx, &brokerv1.StatusRequest{Identity: wrongIdentity()}); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("Status() with mismatched identity: code = %v, want FailedPrecondition", status.Code(err))
	}
	if _, err := client.SetResourcesState(ctx, &brokerv1.SetResourcesStateRequest{
		Identity: wrongIdentity(), Resources: brokerv1.ResourcesState_RESOURCES_STATE_READY,
	}); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("SetResourcesState() with mismatched identity: code = %v, want FailedPrecondition", status.Code(err))
	}
	if _, err := client.Shutdown(ctx, &brokerv1.ShutdownRequest{Identity: wrongIdentity()}); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("Shutdown() with mismatched identity: code = %v, want FailedPrecondition", status.Code(err))
	}

	// None of the rejected calls above must have had any side effect.
	if got := h.State().Resources; got != brokerv1.ResourcesState_RESOURCES_STATE_PENDING {
		t.Errorf("State().Resources = %v after a rejected SetResourcesState, want it unchanged (RESOURCES_STATE_PENDING)", got)
	}
	select {
	case <-h.ShutdownRequested():
		t.Error("ShutdownRequested() closed after a rejected Shutdown call")
	default:
	}
}

func TestHealthServerStatusReportsInitialState(t *testing.T) {
	_, client := startHealthServer(t, testIdentity())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := client.Status(ctx, &brokerv1.StatusRequest{Identity: testIdentity().proto()})
	if err != nil {
		t.Fatalf("Status() = %v, want success", err)
	}
	if resp.Process != brokerv1.ProcessState_PROCESS_STATE_STOPPED {
		t.Errorf("Process = %v, want PROCESS_STATE_STOPPED", resp.Process)
	}
	if resp.Nats != brokerv1.NATSState_NATS_STATE_STARTING {
		t.Errorf("Nats = %v, want NATS_STATE_STARTING", resp.Nats)
	}
	if resp.Jetstream != brokerv1.JetStreamState_JETSTREAM_STATE_UNAVAILABLE {
		t.Errorf("Jetstream = %v, want JETSTREAM_STATE_UNAVAILABLE", resp.Jetstream)
	}
	if resp.Resources != brokerv1.ResourcesState_RESOURCES_STATE_PENDING {
		t.Errorf("Resources = %v, want RESOURCES_STATE_PENDING", resp.Resources)
	}
}

// TestHealthServerStatusReflectsSetters proves Status actually reports
// the live in-process state SetProcess/SetNATS/SetJetStream update, not
// a fixed snapshot taken at construction.
func TestHealthServerStatusReflectsSetters(t *testing.T) {
	h, client := startHealthServer(t, testIdentity())

	h.SetProcess(brokerv1.ProcessState_PROCESS_STATE_RUNNING)
	h.SetNATS(brokerv1.NATSState_NATS_STATE_READY)
	h.SetJetStream(brokerv1.JetStreamState_JETSTREAM_STATE_READY)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := client.Status(ctx, &brokerv1.StatusRequest{Identity: testIdentity().proto()})
	if err != nil {
		t.Fatalf("Status() = %v, want success", err)
	}
	if resp.Process != brokerv1.ProcessState_PROCESS_STATE_RUNNING {
		t.Errorf("Process = %v, want PROCESS_STATE_RUNNING", resp.Process)
	}
	if resp.Nats != brokerv1.NATSState_NATS_STATE_READY {
		t.Errorf("Nats = %v, want NATS_STATE_READY", resp.Nats)
	}
	if resp.Jetstream != brokerv1.JetStreamState_JETSTREAM_STATE_READY {
		t.Errorf("Jetstream = %v, want JETSTREAM_STATE_READY", resp.Jetstream)
	}
}

// TestHealthServerSetResourcesStateTransitionsAndPersists proves the RPC
// actually records the transition — visible both in the RPC's own
// response and in a subsequent, independent Status call — rather than
// merely echoing back what was asked for without storing it.
func TestHealthServerSetResourcesStateTransitionsAndPersists(t *testing.T) {
	h, client := startHealthServer(t, testIdentity())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	resp, err := client.SetResourcesState(ctx, &brokerv1.SetResourcesStateRequest{
		Identity: testIdentity().proto(), Resources: brokerv1.ResourcesState_RESOURCES_STATE_READY,
	})
	if err != nil {
		t.Fatalf("SetResourcesState() = %v, want success", err)
	}
	if resp.Resources != brokerv1.ResourcesState_RESOURCES_STATE_READY {
		t.Fatalf("SetResourcesState().Resources = %v, want RESOURCES_STATE_READY", resp.Resources)
	}

	if got := h.State().Resources; got != brokerv1.ResourcesState_RESOURCES_STATE_READY {
		t.Fatalf("State().Resources = %v, want RESOURCES_STATE_READY", got)
	}
}

// TestHealthServerSetResourcesStateRejectsTransitionOutOfTerminalState is
// the non-blocker regression for enforcing READY/FAILED as terminal:
// once resources has settled into either one, a later call reporting a
// *different* value must be refused — READY → PENDING and FAILED →
// READY must not silently resurrect a resources state `broker
// status`/RunChild's own resources-settled wait already treated as
// final. A repeat call reporting the same terminal value must still
// succeed as a harmless no-op.
func TestHealthServerSetResourcesStateRejectsTransitionOutOfTerminalState(t *testing.T) {
	h, client := startHealthServer(t, testIdentity())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := client.SetResourcesState(ctx, &brokerv1.SetResourcesStateRequest{
		Identity: testIdentity().proto(), Resources: brokerv1.ResourcesState_RESOURCES_STATE_READY,
	}); err != nil {
		t.Fatalf("SetResourcesState(READY) = %v, want success", err)
	}

	_, err := client.SetResourcesState(ctx, &brokerv1.SetResourcesStateRequest{
		Identity: testIdentity().proto(), Resources: brokerv1.ResourcesState_RESOURCES_STATE_PENDING,
	})
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("SetResourcesState(PENDING) after READY: code = %v, want FailedPrecondition", status.Code(err))
	}
	if got := h.State().Resources; got != brokerv1.ResourcesState_RESOURCES_STATE_READY {
		t.Fatalf("State().Resources = %v after a rejected transition, want it to remain RESOURCES_STATE_READY", got)
	}

	// A repeat report of the same terminal value must still succeed.
	if _, err := client.SetResourcesState(ctx, &brokerv1.SetResourcesStateRequest{
		Identity: testIdentity().proto(), Resources: brokerv1.ResourcesState_RESOURCES_STATE_READY,
	}); err != nil {
		t.Fatalf("SetResourcesState(READY) repeated after already READY = %v, want success (idempotent no-op)", err)
	}
}

// TestHealthServerSetResourcesStateRejectsUnspecifiedAndUnknown proves
// the zero-value "unspecified" state and an out-of-range value are both
// refused rather than silently stored — either would otherwise leave
// Status reporting a meaningless value and could make RunChild's
// resources-settled wait (which only treats READY/FAILED as terminal)
// hang until the startup deadline for no discoverable reason.
func TestHealthServerSetResourcesStateRejectsUnspecifiedAndUnknown(t *testing.T) {
	h, client := startHealthServer(t, testIdentity())

	for _, tc := range []struct {
		name string
		val  brokerv1.ResourcesState
	}{
		{"unspecified", brokerv1.ResourcesState_RESOURCES_STATE_UNSPECIFIED},
		{"out of range", brokerv1.ResourcesState(99)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_, err := client.SetResourcesState(ctx, &brokerv1.SetResourcesStateRequest{
				Identity: testIdentity().proto(), Resources: tc.val,
			})
			if status.Code(err) != codes.InvalidArgument {
				t.Fatalf("SetResourcesState(%v): code = %v, want InvalidArgument", tc.val, status.Code(err))
			}
			if got := h.State().Resources; got != brokerv1.ResourcesState_RESOURCES_STATE_PENDING {
				t.Fatalf("State().Resources = %v after a rejected value, want it unchanged (RESOURCES_STATE_PENDING)", got)
			}
		})
	}
}

// TestHealthServerResourcesSettledFiresOnTerminalStateOnly proves
// ResourcesSettled only fires for READY/FAILED, not for the transient
// PENDING transition — a caller waiting on it for "resource bootstrap has
// concluded, one way or the other" must not wake up early on a
// non-terminal update.
func TestHealthServerResourcesSettledFiresOnTerminalStateOnly(t *testing.T) {
	h, client := startHealthServer(t, testIdentity())

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := client.SetResourcesState(ctx, &brokerv1.SetResourcesStateRequest{
		Identity: testIdentity().proto(), Resources: brokerv1.ResourcesState_RESOURCES_STATE_PENDING,
	}); err != nil {
		t.Fatalf("SetResourcesState(PENDING) = %v, want success", err)
	}
	select {
	case s := <-h.ResourcesSettled():
		t.Fatalf("ResourcesSettled() fired for a non-terminal state: %v", s)
	case <-time.After(200 * time.Millisecond):
	}

	if _, err := client.SetResourcesState(ctx, &brokerv1.SetResourcesStateRequest{
		Identity: testIdentity().proto(), Resources: brokerv1.ResourcesState_RESOURCES_STATE_READY,
	}); err != nil {
		t.Fatalf("SetResourcesState(READY) = %v, want success", err)
	}
	select {
	case s := <-h.ResourcesSettled():
		if s != brokerv1.ResourcesState_RESOURCES_STATE_READY {
			t.Fatalf("ResourcesSettled() = %v, want RESOURCES_STATE_READY", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ResourcesSettled() did not fire after a terminal transition")
	}
}

// TestHealthServerShutdownSignalsExactlyOnce proves ShutdownRequested
// closes on the first Shutdown call and that a second call does not
// panic (sync.Once) or block.
func TestHealthServerShutdownSignalsExactlyOnce(t *testing.T) {
	h, client := startHealthServer(t, testIdentity())

	select {
	case <-h.ShutdownRequested():
		t.Fatal("ShutdownRequested() already closed before any Shutdown call")
	default:
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := client.Shutdown(ctx, &brokerv1.ShutdownRequest{Identity: testIdentity().proto()}); err != nil {
		t.Fatalf("first Shutdown() = %v, want success", err)
	}

	select {
	case <-h.ShutdownRequested():
	case <-time.After(2 * time.Second):
		t.Fatal("ShutdownRequested() did not close after Shutdown")
	}

	// A second call must not panic or hang.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	if _, err := client.Shutdown(ctx2, &brokerv1.ShutdownRequest{Identity: testIdentity().proto()}); err != nil {
		t.Fatalf("second Shutdown() = %v, want success", err)
	}
}

// TestHealthServerSocketIsOwnerOnly proves the socket file itself carries
// owner-only permissions — this socket's filesystem boundary, alongside
// the Identity check every RPC also performs.
func TestHealthServerSocketIsOwnerOnly(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "qbrokerhealth")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socketPath := filepath.Join(dir, "control.sock")

	h := NewHealthServer(socketPath, testIdentity())
	go h.Start() //nolint:errcheck // Close drains it in cleanup
	t.Cleanup(h.Close)

	deadline := time.Now().Add(2 * time.Second)
	var info os.FileInfo
	for time.Now().Before(deadline) {
		info, err = os.Stat(socketPath)
		if err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("HealthServer never bound %s: %v", socketPath, err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("control socket permissions = %o, want 0700", perm)
	}
}

// TestHealthServerTightensExistingLooseDirectoryPermissions is the
// regression for MkdirAll's own limitation: MkdirAll's mode argument only
// applies when it actually creates the directory, so a parent directory
// that already existed — left behind by something else with looser
// permissions — was not tightened by Listen at all before this fix. Here
// the directory is pre-created world-writable, and Listen must still
// leave it owner-only.
func TestHealthServerTightensExistingLooseDirectoryPermissions(t *testing.T) {
	base, err := os.MkdirTemp("/tmp", "qbrokerhealth")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(base) })

	dir := filepath.Join(base, "run")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(dir, "control.sock")

	h := NewHealthServer(socketPath, testIdentity())
	listener, err := h.Listen()
	if err != nil {
		t.Fatalf("Listen() = %v, want success", err)
	}
	t.Cleanup(func() { listener.Close() })

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("control socket directory permissions = %o, want 0700 (Listen must tighten a pre-existing loose directory)", perm)
	}
}

// TestHealthServerCloseRemovesSocketFile proves Close actually tears the
// socket down, not merely stops answering RPCs on it.
func TestHealthServerCloseRemovesSocketFile(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "qbrokerhealth")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socketPath := filepath.Join(dir, "control.sock")

	h := NewHealthServer(socketPath, testIdentity())
	go h.Start() //nolint:errcheck

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	h.Close()

	if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
		t.Fatalf("socket file %s still exists after Close: %v", socketPath, err)
	}
}
