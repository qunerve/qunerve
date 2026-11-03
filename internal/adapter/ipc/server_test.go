package ipc

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	runtimev1 "github.com/qunerve/qunerve/api/runtime/v1"
)

// echoServer is the Sprint 1 ping-pong prototype: it bounces the Invoke
// payload straight back to the caller.
type echoServer struct {
	runtimev1.UnimplementedQunerveRuntimeServer
}

func (echoServer) Invoke(_ context.Context, req *runtimev1.InvokeRequest) (*runtimev1.InvokeResponse, error) {
	return &runtimev1.InvokeResponse{Payload: req.Payload}, nil
}

// shortSocketPath returns a socket path under /tmp: macOS caps sun_path at
// 104 bytes, which t.TempDir() paths can exceed.
func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "qipc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "q.sock")
}

func startServer(t *testing.T, socketPath string) {
	t.Helper()
	srv := NewSidecarServer(socketPath, echoServer{})
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start() }()
	t.Cleanup(func() {
		srv.Stop()
		if err := <-errCh; err != nil {
			t.Errorf("Start returned: %v", err)
		}
	})

	waitForListener(t, socketPath)
}

// waitForListener blocks until socketPath accepts a connection. The socket
// file appears at bind, a moment before the listener is ready, so waiting
// for the file alone lets the first RPC meet "connection refused" under load.
func waitForListener(t *testing.T, socketPath string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		conn, err := net.DialTimeout("unix", socketPath, 100*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("socket never accepted a connection: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestPingPongOverUDS(t *testing.T) {
	socketPath := shortSocketPath(t)
	startServer(t, socketPath)

	conn, err := grpc.NewClient("unix://"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial UDS: %v", err)
	}
	defer conn.Close()
	client := runtimev1.NewQunerveRuntimeClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	payload := []byte("ping-raw-bytes-\x00\x01\x02")
	res, err := client.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: "echo",
		Method:      "ping",
		Payload:     payload,
	})
	if err != nil {
		t.Fatalf("Invoke over UDS: %v", err)
	}
	if !bytes.Equal(res.Payload, payload) {
		t.Errorf("pong payload = %q, want %q", res.Payload, payload)
	}
}

// TestStartCreatesMissingSocketDirectory proves Start can bind a socket
// whose parent directory does not exist yet — the common case for a
// sidecar's default declaration (sidecar new's own
// .qunerve/run/<name>.sock), where nothing else in the startup path is
// guaranteed to have created .qunerve/run/ first.
func TestStartCreatesMissingSocketDirectory(t *testing.T) {
	parent, err := os.MkdirTemp("/tmp", "qipc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(parent) })
	socketPath := filepath.Join(parent, "run", "sub", "q.sock")

	if _, err := os.Stat(filepath.Dir(socketPath)); !os.IsNotExist(err) {
		t.Fatalf("test setup: %s must not already exist", filepath.Dir(socketPath))
	}

	startServer(t, socketPath)

	info, err := os.Stat(socketPath)
	if err != nil {
		t.Fatalf("socket was not created: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Errorf("%s is not a socket", socketPath)
	}
}

func TestStopBeforeServeIsClean(t *testing.T) {
	socketPath := shortSocketPath(t)
	srv := NewSidecarServer(socketPath, echoServer{})

	// Force the shutdown-before-Serve ordering that can otherwise occur when
	// a signal arrives immediately after the listener is bound.
	srv.Stop()
	if err := srv.Start(); err != nil {
		t.Fatalf("Start after an intentional Stop returned: %v", err)
	}
	if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
		t.Errorf("socket file still exists after stopped Start (err=%v)", err)
	}
}

// subscribedServer holds every Subscribe stream open until its context
// ends, as the runtime's own Subscribe does, and reports each one as it
// starts.
type subscribedServer struct {
	runtimev1.UnimplementedQunerveRuntimeServer
	started chan struct{}
}

func (s subscribedServer) Subscribe(_ *runtimev1.SubscribeRequest, stream runtimev1.QunerveRuntime_SubscribeServer) error {
	s.started <- struct{}{}
	<-stream.Context().Done()
	return nil
}

// TestStopDoesNotWaitOnConnectedSubscriber proves a long-lived stream from a
// still-connected application cannot hold the sidecar open: Stop closes it
// once the drain timeout passes instead of waiting for the application to
// leave.
func TestStopDoesNotWaitOnConnectedSubscriber(t *testing.T) {
	socketPath := shortSocketPath(t)
	impl := subscribedServer{started: make(chan struct{}, 1)}
	srv := NewSidecarServer(socketPath, impl)
	srv.drainTimeout = 50 * time.Millisecond
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start() }()
	waitForListener(t, socketPath)

	conn, err := grpc.NewClient("unix://"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("dial UDS: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stream, err := runtimev1.NewQunerveRuntimeClient(conn).Subscribe(ctx, &runtimev1.SubscribeRequest{Topic: "orders"})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	select {
	case <-impl.started:
	case <-time.After(2 * time.Second):
		t.Fatal("Subscribe never reached the server")
	}

	stopped := make(chan struct{})
	go func() {
		srv.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop is still waiting on a connected subscriber")
	}

	if err := <-errCh; err != nil {
		t.Errorf("Start returned: %v", err)
	}
	if _, err := stream.Recv(); err == nil {
		t.Error("subscriber stream still open after Stop")
	}
}

func TestSocketPermissionsAndCleanup(t *testing.T) {
	socketPath := shortSocketPath(t)

	// Pre-create a stale socket file: Start must replace it.
	if err := os.WriteFile(socketPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	srv := NewSidecarServer(socketPath, echoServer{})
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start() }()

	// Start tightens permissions just after binding, so the socket briefly
	// exists with umask permissions; wait for the tightened mode rather than
	// sampling the first socket that appears.
	deadline := time.Now().Add(2 * time.Second)
	for {
		info, err := os.Stat(socketPath)
		isSocket := err == nil && info.Mode()&os.ModeSocket != 0
		if isSocket && info.Mode().Perm() == 0o700 {
			break
		}
		if time.Now().After(deadline) {
			if !isSocket {
				t.Fatal("socket was never bound")
			}
			t.Fatalf("socket permissions = %o, want 700", info.Mode().Perm())
		}
		time.Sleep(5 * time.Millisecond)
	}

	srv.Stop()
	if err := <-errCh; err != nil {
		t.Errorf("Start returned: %v", err)
	}
	if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
		t.Errorf("socket file still exists after Stop (err=%v)", err)
	}
}
