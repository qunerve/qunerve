package project

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	runtimev1 "github.com/qunerve/qunerve/api/runtime/v1"
	"github.com/qunerve/qunerve/internal/cliprocess"
	"github.com/qunerve/qunerve/internal/ipc"
	iproject "github.com/qunerve/qunerve/internal/project"
)

// setRunDir isolates cliprocess's run directory to a fresh temp dir per
// test, so these tests never touch a real ~/.qunerve/run.
func setRunDir(t *testing.T) {
	t.Helper()
	t.Setenv(cliprocess.RunDirEnv, t.TempDir())
}

// chdir changes the working directory to dir for the duration of the
// test — discoverProjectDir resolves the project from the working
// directory, the same way `deployment bind` does.
func chdir(t *testing.T, dir string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })
}

// insecureProjectFixture creates a auth: none project directory with
// one declared sidecar, requiring no security domain — enough for the
// process-management tests (start/detach/ps/stop/restart), which exercise
// cliprocess plumbing rather than security resolution.
func insecureProjectFixture(t *testing.T, sidecarName string) string {
	t.Helper()
	return insecureProjectFixtureWithSocket(t, sidecarName, "")
}

// insecureProjectFixtureWithSocket is insecureProjectFixture with an
// explicit ipc_socket_path. Every process-management test now needs its
// declared socket to actually be bindable — stopInstance/restart always
// verify launch identity through it, with no bypass — so the default
// (empty) case uses shortSocketPath rather than a path under t.TempDir():
// t.TempDir()'s own path already embeds the test's name, which combined
// with a ".qunerve/run/<name>.sock" suffix routinely exceeds macOS's
// sun_path length limit (the same failure mode already worked around in
// test/e2e and sidecar_daemon_test.go's real-broker test).
func insecureProjectFixtureWithSocket(t *testing.T, sidecarName, socketPath string) string {
	t.Helper()
	dir := t.TempDir()
	qunerveYAML := "version: 1\nname: example\nauth: none\nbroker:\n  client_url: nats://127.0.0.1:4222\n"
	if err := os.WriteFile(filepath.Join(dir, "qunerve.yaml"), []byte(qunerveYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sidecars"), 0o700); err != nil {
		t.Fatal(err)
	}
	if socketPath == "" {
		socketPath = shortSocketPath(t, sidecarName)
	}
	body := "node:\n  id: " + sidecarName + "\n  ipc_socket_path: " + socketPath + "\n"
	if err := os.WriteFile(filepath.Join(dir, "sidecars", sidecarName+".yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// fakeDaemon builds a tiny shell-script stand-in for the qunerve binary's
// --internal-child behavior, for exercising runSidecarDetached's
// re-exec/PID/log plumbing without a real broker connection. It ignores
// every argument except --name, and on SIGTERM removes its own instance
// directory before exiting — mimicking cmdSidecarStart's deferred
// cliprocess.Deregister — so stop/restart's "wait for deregistration" has
// something real to observe.
func fakeDaemon(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake-qunerve")
	script := `#!/bin/sh
name=""
while [ $# -gt 0 ]; do
  case "$1" in
    --name) name="$2"; shift 2 ;;
    *) shift ;;
  esac
done
cleanup() {
  rm -rf "$QUNERVE_RUN_DIR/$name"
  exit 0
}
trap cleanup TERM
sleep 300 &
wait $!
`
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake daemon script: %v", err)
	}
	return path
}

// withFakeDaemon points execPath at fakeDaemon's script for the duration
// of the test.
func withFakeDaemon(t *testing.T) {
	t.Helper()
	path := fakeDaemon(t)
	original := execPath
	execPath = func() (string, error) { return path, nil }
	t.Cleanup(func() { execPath = original })
}

// testInstanceToken is the launch identity ordinary process-management
// tests register their instances under, always backed by a real (fake)
// control server answering with the same token — stopInstance/restart
// never signal without verifying it, with no bypass for a freshly
// registered instance, so every "live" test double needs one now. Only
// the identity-verification tests (TestStopInstanceRefuses*,
// TestStopInstanceSignalsWhenLaunchIdentityVerified) pick their own token
// and deliberately mismatched or absent control server instead, via
// registerLiveInstanceWithSignalMarker/startFakeControl directly.
const testInstanceToken = "test-instance-token"

// registerLiveInstance starts a long-lived, harmless subprocess and
// registers it under id, standing in for a real qunerve instance without
// needing a broker.
func registerLiveInstance(t *testing.T, id, projectDir, sidecarName string) *os.Process {
	t.Helper()
	return registerLiveInstanceWithToken(t, id, projectDir, sidecarName, testInstanceToken)
}

// registerLiveInstanceWithToken is registerLiveInstance with an explicit
// launch identity token. It also binds a real (fake) control server at
// the sidecar's own declared socket, answering with that same token: with
// no startup-grace bypass, verifyLaunchIdentity always dials this before
// stop/restart may signal, even for an instance registered moments ago.
func registerLiveInstanceWithToken(t *testing.T, id, projectDir, sidecarName, token string) *os.Process {
	t.Helper()
	cfg, err := iproject.LoadSidecarConfig(projectDir, sidecarName)
	if err != nil {
		t.Fatal(err)
	}
	startFakeControl(t, resolveSocketPath(projectDir, cfg.Node.IPCSocketPath), token)

	cmd := exec.Command("sleep", "300")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start throwaway process: %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill() }) //nolint:errcheck // best-effort cleanup

	dir, err := cliprocess.Claim(context.Background(), id)
	if err != nil {
		t.Fatalf("Claim(%q) = %v, want success", id, err)
	}
	if err := cliprocess.Finalize(dir, cmd.Process.Pid, encodeInstancePointer(projectDir, sidecarName, token)); err != nil {
		t.Fatalf("Finalize(%q) = %v, want success", id, err)
	}
	return cmd.Process
}

// registerLiveInstanceWithSignalMarker is registerLiveInstanceWithToken,
// but the process it registers touches markerPath if (and only if) it
// actually receives SIGTERM. A bare liveness probe (signal 0) cannot
// reliably tell "never signaled" apart from "signaled and now a zombie
// still holding its pid" — most systems answer signal 0 successfully
// against a zombie's pid until something reaps it, which every test here
// deliberately never does — so a refusal test that wants to prove SIGTERM
// itself was never sent has to observe something SIGTERM delivery alone
// leaves behind, not liveness.
func registerLiveInstanceWithSignalMarker(t *testing.T, id, projectDir, sidecarName, token string) (proc *os.Process, markerPath string) {
	t.Helper()
	dir := t.TempDir()
	markerPath = filepath.Join(dir, "signaled")
	readyPath := filepath.Join(dir, "ready")
	// The ready marker is written right after the trap is installed, and
	// the caller waits for it below before returning: signalling this
	// process before its own trap is actually registered would kill it via
	// TERM's default disposition without ever touching markerPath, making
	// a refusal test that checks for markerPath's absence pass whether or
	// not the identity check under test actually ran.
	script := "trap 'touch " + markerPath + "; exit 0' TERM\ntouch " + readyPath + "\nsleep 300 &\nwait $!\n"
	scriptPath := filepath.Join(dir, "probe.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("sh", scriptPath)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start signal-probe process: %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill() }) //nolint:errcheck // best-effort cleanup

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := os.Stat(readyPath); err != nil {
		t.Fatalf("signal-probe process never installed its trap: %v", err)
	}

	instDir, err := cliprocess.Claim(context.Background(), id)
	if err != nil {
		t.Fatalf("Claim(%q) = %v, want success", id, err)
	}
	if err := cliprocess.Finalize(instDir, cmd.Process.Pid, encodeInstancePointer(projectDir, sidecarName, token)); err != nil {
		t.Fatalf("Finalize(%q) = %v, want success", id, err)
	}
	return cmd.Process, markerPath
}

// registerLiveInstanceIgnoringTerm registers a real, verifiable instance
// (a matching fake control server included, same as
// registerLiveInstanceWithToken) whose process ignores SIGTERM outright —
// for tests simulating a concurrent deregister racing stopInstance's own
// force-escalation path: the process survives the initial SIGTERM (so
// waitDeregistered times out) and stays alive afterward. It returns the
// *exec.Cmd, not just its Process: a plain liveness probe (signal 0)
// cannot tell "never signaled again" apart from "SIGKILL'd and now a
// zombie still holding its pid" — most systems answer signal 0
// successfully against a zombie's pid until something reaps it — so
// telling the two apart needs cmd.Wait() (which does reap it): it returns
// promptly if the process has already exited, or blocks if it is still
// genuinely running.
func registerLiveInstanceIgnoringTerm(t *testing.T, id, projectDir, sidecarName, token string) *exec.Cmd {
	t.Helper()
	cfg, err := iproject.LoadSidecarConfig(projectDir, sidecarName)
	if err != nil {
		t.Fatal(err)
	}
	startFakeControl(t, resolveSocketPath(projectDir, cfg.Node.IPCSocketPath), token)

	dir := t.TempDir()
	readyPath := filepath.Join(dir, "ready")
	script := "trap '' TERM\ntouch " + readyPath + "\nsleep 300 &\nwait $!\n"
	scriptPath := filepath.Join(dir, "probe.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("sh", scriptPath)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start signal-probe process: %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill() }) //nolint:errcheck // best-effort cleanup

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := os.Stat(readyPath); err != nil {
		t.Fatalf("signal-probe process never installed its trap: %v", err)
	}

	instDir, err := cliprocess.Claim(context.Background(), id)
	if err != nil {
		t.Fatalf("Claim(%q) = %v, want success", id, err)
	}
	if err := cliprocess.Finalize(instDir, cmd.Process.Pid, encodeInstancePointer(projectDir, sidecarName, token)); err != nil {
		t.Fatalf("Finalize(%q) = %v, want success", id, err)
	}
	return cmd
}

// replaceRegistration simulates id being claimed by an unrelated relaunch
// of the same sidecar while some other tracked process (real or not) is
// still alive under that same id's own PID: it deregisters whatever is
// currently tracked under id and registers a brand-new process and token
// in its place, standing in for "the original instance's own clean
// deregister, followed by `sidecar start` reusing id" happening entirely
// between two calls a caller under test makes. It does not require the
// process being replaced to actually be dead — cliprocess itself does not
// either, since Deregister only ever removes tracked state, never signals
// anything.
//
// It reports failure through its error return rather than t.Fatal: it is
// meant to be called from a background goroutine (a test racing it against
// stopInstance's own blind window), and t.Fatal there would only unwind
// that goroutine — via runtime.Goexit, which does not stop the test or
// even necessarily the process it started — rather than the test itself,
// possibly leaving the test hanging on something this goroutine was
// supposed to produce instead of surfacing the failure. t.Cleanup is safe
// from any goroutine, so cleanup registration still happens here.
func replaceRegistration(t *testing.T, id, projectDir, sidecarName, token string) (*os.Process, error) {
	t.Helper()
	if err := cliprocess.Deregister(id); err != nil {
		return nil, fmt.Errorf("deregister %q: %w", id, err)
	}

	cfg, err := iproject.LoadSidecarConfig(projectDir, sidecarName)
	if err != nil {
		return nil, err
	}
	if err := startFakeControlErr(t, resolveSocketPath(projectDir, cfg.Node.IPCSocketPath), token); err != nil {
		return nil, err
	}

	cmd := exec.Command("sleep", "300")
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start throwaway process: %w", err)
	}
	t.Cleanup(func() { cmd.Process.Kill() }) //nolint:errcheck // best-effort cleanup

	dir, err := cliprocess.Claim(context.Background(), id)
	if err != nil {
		return nil, fmt.Errorf("claim %q: %w", id, err)
	}
	if err := cliprocess.Finalize(dir, cmd.Process.Pid, encodeInstancePointer(projectDir, sidecarName, token)); err != nil {
		return nil, fmt.Errorf("finalize %q: %w", id, err)
	}
	return cmd.Process, nil
}

// registerDeadInstance registers a PID that is guaranteed not to be
// alive, standing in for a crashed instance.
func registerDeadInstance(t *testing.T, id, projectDir, sidecarName string) {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatalf("run throwaway process: %v", err)
	}

	dir, err := cliprocess.Claim(context.Background(), id)
	if err != nil {
		t.Fatalf("Claim(%q) = %v, want success", id, err)
	}
	if err := cliprocess.Finalize(dir, cmd.Process.Pid, encodeInstancePointer(projectDir, sidecarName, testInstanceToken)); err != nil {
		t.Fatalf("Finalize(%q) = %v, want success", id, err)
	}
}

// backdateInstance rewrites id's recorded start time to well before now.
// verifyLaunchIdentity always verifies regardless of age — this only
// changes an unverifiable instance's error wording from "still starting"
// to "could not verify... reused pid", matching what a long-running
// instance's failure actually looks like in the tests that call this.
func backdateInstance(t *testing.T, id string) {
	t.Helper()
	base, err := cliprocess.BaseDir()
	if err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(base, id, "pid")
	old := time.Now().Add(-2 * startupGrace)
	if err := os.Chtimes(pidPath, old, old); err != nil {
		t.Fatal(err)
	}
}

// shortSocketPath returns a socket path short enough to stay under macOS's
// sun_path length limit regardless of the calling test's own name.
func shortSocketPath(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "qsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, name+".sock")
}

// fakeControlServerInstanceID implements runtimev1.QunerveRuntimeServer,
// answering Status with a fixed, canned instance_id — standing in for a
// real sidecar's control socket in tests that need verifyLaunchIdentity to
// see a specific (matching or deliberately mismatched) launch identity
// without a real broker connection.
type fakeControlServerInstanceID struct {
	runtimev1.UnimplementedQunerveRuntimeServer
	instanceID string
}

func (f *fakeControlServerInstanceID) Status(context.Context, *runtimev1.StatusRequest) (*runtimev1.StatusResponse, error) {
	return &runtimev1.StatusResponse{BrokerConnected: true, InstanceId: f.instanceID}, nil
}

// startFakeControl binds a fake control socket at socketPath — creating
// its parent directory, since a fresh fixture does not have one — serving
// Status with instanceID. It stops the server on test cleanup. Only for
// use from the goroutine running the test itself: it calls t.Fatal on
// failure.
func startFakeControl(t *testing.T, socketPath, instanceID string) {
	t.Helper()
	if err := startFakeControlErr(t, socketPath, instanceID); err != nil {
		t.Fatal(err)
	}
}

// startFakeControlErr is startFakeControl reporting failure through its
// error return instead of t.Fatal, for callers running in a background
// goroutine (t.Fatal there only unwinds that goroutine, not the test).
// t.Cleanup remains safe to call from any goroutine, so the server is
// still stopped on test cleanup.
func startFakeControlErr(t *testing.T, socketPath, instanceID string) error {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return err
	}
	srv := ipc.NewSidecarServer(socketPath, &fakeControlServerInstanceID{instanceID: instanceID})
	go srv.Start() //nolint:errcheck // Stop drains it in cleanup
	t.Cleanup(srv.Stop)
	// Give the listener a moment to bind before the test dials it.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(socketPath); err == nil {
			return nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fmt.Errorf("fake control server never bound %s", socketPath)
}
