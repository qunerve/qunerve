package broker

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qunerve/qunerve/internal/broker/lifecycle"
)

// unixSocketPath keeps the path short enough for the sun_path limit (104 bytes
// on darwin, 108 on linux), which t.TempDir() alone can exceed.
func unixSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "qsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) }) //nolint:errcheck // test cleanup
	return filepath.Join(dir, "c.sock")
}

// staleSocketPath binds and then closes a listener without unlinking, leaving
// the socket file a crashed broker would leave behind.
func staleSocketPath(t *testing.T) string {
	t.Helper()
	path := unixSocketPath(t)
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("stale socket file should remain: %v", err)
	}
	return path
}

func TestConfirmControlSocketMissingIsNotRunning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.sock")
	if err := confirmControlSocket(path); !errors.Is(err, lifecycle.ErrNotRunning) {
		t.Fatalf("missing socket: got %v, want ErrNotRunning", err)
	}
}

func TestConfirmControlSocketEmptyPathIsError(t *testing.T) {
	err := confirmControlSocket("")
	if err == nil || errors.Is(err, lifecycle.ErrNotRunning) {
		t.Fatalf("empty path: got %v, want a real error", err)
	}
}

// Linux returns ECONNREFUSED when connecting to a regular file or a directory,
// which is indistinguishable from a stale socket at the dial layer. With only
// the dial probe, a non-socket would therefore be classified as absence and
// authorize reclaim. This Lstat type check is the guard that prevents it, so it
// is load-bearing rather than redundant. (Darwin reports ENOTSOCK, which is why
// a Darwin-only experiment makes this check look unnecessary.)
func TestConfirmControlSocketWrongTypeIsError(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(string) error
	}{
		{"regular file", func(p string) error { return os.WriteFile(p, nil, 0o600) }},
		{"directory", func(p string) error { return os.Mkdir(p, 0o755) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "notasocket")
			if err := tc.make(path); err != nil {
				t.Fatal(err)
			}
			err := confirmControlSocket(path)
			if err == nil || errors.Is(err, lifecycle.ErrNotRunning) {
				t.Fatalf("%s: got %v, want a real error", tc.name, err)
			}
		})
	}
}

func TestConfirmControlSocketPresentIsNil(t *testing.T) {
	path := unixSocketPath(t)
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // test cleanup
	if err := confirmControlSocket(path); err != nil {
		t.Fatalf("live socket: got %v, want nil", err)
	}
}

// A stale socket left by a crashed broker must be reclaimable, otherwise the
// crash wedges every later start.
func TestClassifyUnavailableStaleSocketIsNotRunning(t *testing.T) {
	reg := lifecycle.Registration{ControlSocketPath: staleSocketPath(t)}
	got := classifyUnavailable(context.Background(), reg, errors.New("rpc unavailable"))
	if !errors.Is(got, lifecycle.ErrNotRunning) {
		t.Fatalf("stale socket: got %v, want ErrNotRunning", got)
	}
}

func TestClassifyUnavailableVanishedSocketIsNotRunning(t *testing.T) {
	reg := lifecycle.Registration{ControlSocketPath: unixSocketPath(t)}
	got := classifyUnavailable(context.Background(), reg, errors.New("rpc unavailable"))
	if !errors.Is(got, lifecycle.ErrNotRunning) {
		t.Fatalf("vanished socket: got %v, want ErrNotRunning", got)
	}
}

// The OS can reuse a dead broker's exact PID, so a live signal-0 result proves
// nothing about this broker. Reachability of the control socket must decide on
// its own; see TestStartReclaimsStaleRegistrationWithUnrelatedLivePID.
func TestClassifyUnavailableIgnoresProcessLiveness(t *testing.T) {
	rpcErr := errors.New("rpc unavailable")
	for _, tc := range []struct {
		name string
		path string
	}{
		{"stale socket", staleSocketPath(t)},
		{"vanished socket", unixSocketPath(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := lifecycle.Registration{ControlSocketPath: tc.path, PID: os.Getpid()}
			if got := classifyUnavailable(context.Background(), reg, rpcErr); !errors.Is(got, lifecycle.ErrNotRunning) {
				t.Fatalf("%s with a live pid: got %v, want ErrNotRunning", tc.name, got)
			}
		})
	}
}

// A reachable endpoint is never absence, whatever the RPC failure was.
func TestClassifyUnavailableConnectableKeepsError(t *testing.T) {
	path := unixSocketPath(t)
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close() //nolint:errcheck // test cleanup

	rpcErr := errors.New("rpc unavailable")
	reg := lifecycle.Registration{ControlSocketPath: path, PID: os.Getpid()}
	got := classifyUnavailable(context.Background(), reg, rpcErr)
	if !errors.Is(got, rpcErr) {
		t.Fatalf("connectable socket: got %v, want the original error", got)
	}
	if errors.Is(got, lifecycle.ErrNotRunning) {
		t.Fatal("connectable socket must never report ErrNotRunning")
	}
}

// An unusable socket address (here, one past the sun_path limit) fails with
// EINVAL. That is a configuration fault, not proof of absence, and was one of
// the error strings the previous implementation wrongly treated as absence.
func TestClassifyUnavailableInvalidAddressKeepsError(t *testing.T) {
	rpcErr := errors.New("rpc unavailable")
	reg := lifecycle.Registration{
		ControlSocketPath: filepath.Join(t.TempDir(), strings.Repeat("x", 120)+".sock"),
		PID:               os.Getpid(),
	}
	got := classifyUnavailable(context.Background(), reg, rpcErr)
	if !errors.Is(got, rpcErr) {
		t.Fatalf("invalid address: got %v, want the original error", got)
	}
	if errors.Is(got, lifecycle.ErrNotRunning) {
		t.Fatal("invalid address must never report ErrNotRunning")
	}
	if !strings.Contains(got.Error(), "control socket probe") {
		t.Fatalf("dial diagnostic should be preserved, got %v", got)
	}
}

func TestHandshakeMissingSocketIsNotRunning(t *testing.T) {
	reg := lifecycle.Registration{ControlSocketPath: unixSocketPath(t), PID: os.Getpid()}
	err := ControlAdapter{}.Handshake(context.Background(), reg)
	if !errors.Is(err, lifecycle.ErrNotRunning) {
		t.Fatalf("missing socket: got %v, want ErrNotRunning", err)
	}
}

func TestHandshakeNonSocketPathIsError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notasocket")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	reg := lifecycle.Registration{ControlSocketPath: path, PID: os.Getpid()}
	err := ControlAdapter{}.Handshake(context.Background(), reg)
	if err == nil || errors.Is(err, lifecycle.ErrNotRunning) {
		t.Fatalf("non-socket path: got %v, want a real error", err)
	}
}
