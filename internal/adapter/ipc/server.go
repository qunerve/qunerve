package ipc

import (
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc"

	runtimev1 "github.com/qunerve/qunerve/api/runtime/v1"
	"github.com/qunerve/qunerve/internal/core/payload"
)

// defaultDrainTimeout bounds how long Stop waits for in-flight RPCs before
// closing the connections that remain. Long-lived streams — Subscribe and
// Serve — end only when their application disconnects, so an unbounded
// graceful drain lets any connected application hold the sidecar open
// indefinitely. It stays well inside the supervisor's stop timeout
// (cmd/qunerve/sidecar stopTimeout), so `sidecar stop` succeeds without
// --force.
const defaultDrainTimeout = 5 * time.Second

type SidecarServer struct {
	grpcServer   *grpc.Server
	socketPath   string
	drainTimeout time.Duration
}

func NewSidecarServer(socketPath string, impl runtimev1.QunerveRuntimeServer) *SidecarServer {
	// The application socket carries every payload on every routing path.
	// Sized above any limit configuration can resolve, so an oversized
	// message meets the runtime's own check — which names both sizes —
	// rather than a transport limit that does not.
	srv := grpc.NewServer(
		grpc.MaxRecvMsgSize(payload.TransportRailBytes),
		grpc.MaxSendMsgSize(payload.TransportRailBytes),
	)
	runtimev1.RegisterQunerveRuntimeServer(srv, impl)

	return &SidecarServer{
		grpcServer:   srv,
		socketPath:   socketPath,
		drainTimeout: defaultDrainTimeout,
	}
}

// Start binds the Unix socket and serves until Stop is called. It blocks.
func (s *SidecarServer) Start() error {
	// The socket's parent directory is not guaranteed to exist: a
	// declaration's ipc_socket_path is routinely relative to the project
	// directory (sidecar new's own default, .qunerve/run/<name>.sock), and
	// nothing else in the sidecar startup path creates .qunerve/run/ unless
	// broker.WriteEffectiveConfig happens to have run first for an
	// unrelated reason.
	if err := os.MkdirAll(filepath.Dir(s.socketPath), 0o700); err != nil {
		return fmt.Errorf("create socket directory: %w", err)
	}

	// Clean up socket files from prior executions
	if err := os.Remove(s.socketPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale socket: %w", err)
	}

	listener, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("bind unix socket: %w", err)
	}

	// Owner-only access: local applications must run as the same user.
	if err := os.Chmod(s.socketPath, 0o700); err != nil {
		listener.Close()
		return fmt.Errorf("chmod socket: %w", err)
	}
	defer listener.Close()
	defer os.Remove(s.socketPath)

	log.Printf("Qunerve sidecar running over Unix Domain Socket: %s", s.socketPath)
	err = s.grpcServer.Serve(listener)
	// Stop may win the narrow race after the socket is bound but before Serve
	// begins. gRPC reports that intentional shutdown as ErrServerStopped; it
	// is a clean lifecycle transition, not a sidecar startup failure.
	if errors.Is(err, grpc.ErrServerStopped) {
		return nil
	}
	return err
}

// Stop gracefully drains in-flight RPCs, stops the server, and removes the
// socket file. Streams still open after the drain timeout are closed, and
// their applications observe the connection ending. Safe to call from a
// signal handler goroutine.
func (s *SidecarServer) Stop() {
	drained := make(chan struct{})
	go func() {
		s.grpcServer.GracefulStop()
		close(drained)
	}()
	select {
	case <-drained:
	case <-time.After(s.drainTimeout):
		// Stop closes every remaining connection, which also releases the
		// GracefulStop still waiting on them.
		s.grpcServer.Stop()
		<-drained
	}
	_ = os.Remove(s.socketPath)
}
