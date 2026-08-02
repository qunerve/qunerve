package ipc

import (
	"bytes"
	"context"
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

	// Wait for the socket to be bound.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(socketPath); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("socket was never bound")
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

func TestSocketPermissionsAndCleanup(t *testing.T) {
	socketPath := shortSocketPath(t)

	// Pre-create a stale socket file: Start must replace it.
	if err := os.WriteFile(socketPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}

	srv := NewSidecarServer(socketPath, echoServer{})
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Start() }()

	deadline := time.Now().Add(2 * time.Second)
	var info os.FileInfo
	for {
		var err error
		info, err = os.Stat(socketPath)
		if err == nil && info.Mode()&os.ModeSocket != 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket was never bound")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Errorf("socket permissions = %o, want 700", perm)
	}

	srv.Stop()
	if err := <-errCh; err != nil {
		t.Errorf("Start returned: %v", err)
	}
	if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
		t.Errorf("socket file still exists after Stop (err=%v)", err)
	}
}
