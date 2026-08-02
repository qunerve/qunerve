package sidecar

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/infra/cliprocess"
	"github.com/qunerve/qunerve/internal/infra/clitest"
)

func TestControlStatusStartingWithinGrace(t *testing.T) {
	in := cliprocess.Instance{
		ID:         "payment",
		ConfigPath: "malformed", // decodeInstancePointer fails -> falls through to the grace-window mapping
		StartedAt:  time.Now(),
	}
	if got := controlStatus(in); got != "starting" {
		t.Fatalf("controlStatus() = %q, want %q (recently started, socket not reachable yet)", got, "starting")
	}
}

func TestControlStatusUnreachableAfterGrace(t *testing.T) {
	in := cliprocess.Instance{
		ID:         "payment",
		ConfigPath: "malformed",
		StartedAt:  time.Now().Add(-2 * startupGrace),
	}
	if got := controlStatus(in); got != "unreachable" {
		t.Fatalf("controlStatus() = %q, want %q (past the startup grace window)", got, "unreachable")
	}
}

func TestControlStatusUnreachableForRealConfigNoServer(t *testing.T) {
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	in := cliprocess.Instance{
		ID:         "payment",
		ConfigPath: encodeInstancePointer(projectDir, "payment", testInstanceToken),
		StartedAt:  time.Now().Add(-2 * startupGrace),
	}
	// A valid, resolvable sidecar declaration but nothing listening on its
	// socket: the RPC dial itself fails, which must map to unreachable
	// past the grace window, not bubble up an error.
	if got := controlStatus(in); got != "unreachable" {
		t.Fatalf("controlStatus() = %q, want %q (no listener on the socket)", got, "unreachable")
	}
}

func TestCmdSidecarPSListsRegisteredInstances(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	registerLiveInstance(t, "payment", projectDir, "payment")
	registerDeadInstance(t, "checkout", projectDir, "payment")

	if err := cmdSidecarPS(nil); err != nil {
		t.Fatalf("cmdSidecarPS() = %v, want success", err)
	}
}

func TestStopInstanceRejectsNotRunning(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	registerDeadInstance(t, "checkout", projectDir, "payment")

	err := stopInstance("checkout", false, 200*time.Millisecond, 20*time.Millisecond)
	if err == nil {
		t.Fatal("stopInstance() = nil, want an error for an already-stopped instance")
	}
}

func TestStopInstanceSucceedsOnCleanDeregister(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	registerLiveInstance(t, "payment", projectDir, "payment")

	// Simulate the instance's own graceful shutdown completing shortly
	// after receiving SIGTERM — in production this is cmdSidecarStart's
	// deferred cliprocess.Deregister once runSidecarDaemon returns.
	go func() {
		time.Sleep(50 * time.Millisecond)
		cliprocess.Deregister("payment") //nolint:errcheck
	}()

	if err := stopInstance("payment", false, 2*time.Second, 20*time.Millisecond); err != nil {
		t.Fatalf("stopInstance() = %v, want success", err)
	}
	if _, err := cliprocess.Get("payment"); err == nil {
		t.Fatal("instance still tracked after a successful stop")
	}
}

func TestStopInstanceTimesOutWithoutForce(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	registerLiveInstance(t, "payment", projectDir, "payment")
	// Nothing deregisters it: the process is alive and won't remove its
	// own tracked state on SIGTERM (no daemon logic behind this test
	// double), so the wait must time out.

	err := stopInstance("payment", false, 100*time.Millisecond, 20*time.Millisecond)
	if err == nil {
		t.Fatal("stopInstance() = nil, want a timeout error")
	}
}

func TestStopInstanceForceKillsAndDeregisters(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	registerLiveInstance(t, "payment", projectDir, "payment")

	if err := stopInstance("payment", true, 100*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatalf("stopInstance(force=true) = %v, want success", err)
	}
	if _, err := cliprocess.Get("payment"); err == nil {
		t.Fatal("instance still tracked after force-kill")
	}
}

// TestStopInstanceRefusesWhenControlSocketUnreachable reproduces the
// reported PID-reuse vulnerability: cliprocess still records a live PID
// (isAlive is a bare signal-0 probe, satisfied by any process holding that
// PID number), but nothing is listening on the sidecar's own control
// socket — exactly what a genuinely reused PID looks like from the CLI's
// side, since the process actually behind that PID today is not this
// sidecar at all. stop must refuse to signal it rather than trusting the
// bare PID, and the unrelated process at that PID must be left alone.
func TestStopInstanceRefusesWhenControlSocketUnreachable(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	_, marker := registerLiveInstanceWithSignalMarker(t, "payment", projectDir, "payment", testInstanceToken)
	backdateInstance(t, "payment") // past startupGrace: no fake control server bound

	err := stopInstance("payment", false, 100*time.Millisecond, 20*time.Millisecond)
	if err == nil {
		t.Fatal("stopInstance() = nil, want a refusal when the control socket is unreachable")
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the unrelated process received SIGTERM despite a failed identity check")
	}
}

// TestStopInstanceRefusesOnInstanceIDMismatch is the other half of the
// same defense: something does answer the control socket, but reports a
// different launch identity than the one this instance was Finalized
// with — a different qunerve instance now occupying the reused PID's
// former socket path, or (equivalently, from the CLI's point of view) an
// unrelated process. stop must still refuse.
func TestStopInstanceRefusesOnInstanceIDMismatch(t *testing.T) {
	setRunDir(t)
	socketPath := clitest.ShortSocketPath(t, "payment")
	projectDir := clitest.InsecureProjectFixtureWithSocket(t, "payment", socketPath)
	_, marker := registerLiveInstanceWithSignalMarker(t, "payment", projectDir, "payment", "the-real-token")
	backdateInstance(t, "payment")

	startFakeControl(t, socketPath, "a-different-token")

	err := stopInstance("payment", false, 100*time.Millisecond, 20*time.Millisecond)
	if err == nil {
		t.Fatal("stopInstance() = nil, want a refusal on an instance_id mismatch")
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the unrelated process received SIGTERM despite a mismatched instance_id")
	}
}

// TestStopInstanceSignalsWhenLaunchIdentityVerified proves the fix does
// not break a legitimate, long-running instance: past startupGrace, with
// its own control socket answering with the exact token it was Finalized
// with, stop must still be able to signal it.
func TestStopInstanceSignalsWhenLaunchIdentityVerified(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	registerLiveInstanceWithToken(t, "payment", projectDir, "payment", "the-real-token")
	backdateInstance(t, "payment")

	// Nothing behind the fake control server deregisters on SIGTERM, so
	// this exercises force to observe the signal actually landing.
	if err := stopInstance("payment", true, 200*time.Millisecond, 20*time.Millisecond); err != nil {
		t.Fatalf("stopInstance(force=true) = %v, want success once identity is verified", err)
	}
	if _, err := cliprocess.Get("payment"); err == nil {
		t.Fatal("instance still tracked after a verified force-kill")
	}
}

// TestStopInstanceNeverBypassesVerificationWithinGrace proves there is no
// startup-grace exemption from identity verification: an instance
// registered moments ago, whose control socket is unreachable, must be
// refused exactly like one registered long ago — the previous version of
// this check skipped verification entirely inside startupGrace, which
// would let a PID reused within that same window go unverified.
func TestStopInstanceNeverBypassesVerificationWithinGrace(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	_, marker := registerLiveInstanceWithSignalMarker(t, "payment", projectDir, "payment", testInstanceToken)
	// Deliberately not backdated: this instance was just registered, still
	// well inside startupGrace.

	err := stopInstance("payment", false, 100*time.Millisecond, 20*time.Millisecond)
	if err == nil {
		t.Fatal("stopInstance() = nil, want a refusal even within startupGrace when the control socket is unreachable")
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the unrelated process received SIGTERM despite being unverifiable within startupGrace")
	}
}

// TestStopInstanceForceNeverSignalsAfterConcurrentDeregister reproduces
// the second reported bug: force's own re-check re-fetches the instance,
// but if that lookup fails (something else — a concurrent `sidecar rm`, or
// the instance's own delayed self-deregister — already removed it), a
// missing registration means already stopped, not "signal whatever the
// stale process handle still points at". The process here ignores SIGTERM
// (so the initial wait times out and the force path is reached) and is
// deregistered out from under stopInstance immediately afterward, standing
// in for that race; it must survive — SIGKILL must never reach it.
func TestStopInstanceForceNeverSignalsAfterConcurrentDeregister(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	cmd := registerLiveInstanceIgnoringTerm(t, "payment", projectDir, "payment", testInstanceToken)

	// timeout (50ms) < poll (200ms): waitDeregistered checks once, near
	// t=0 (not yet deregistered), then sleeps the full poll interval — its
	// deadline expires during that sleep, so it returns false without ever
	// checking again. Deregistering at t=10ms lands inside that blind
	// window: waitDeregistered never observes it, so stopInstance reaches
	// the force block still believing the instance registered, and only
	// the force block's own re-check can catch that it is now gone.
	go func() {
		time.Sleep(10 * time.Millisecond)
		cliprocess.Deregister("payment") //nolint:errcheck
	}()

	if err := stopInstance("payment", true, 50*time.Millisecond, 200*time.Millisecond); err != nil {
		t.Fatalf("stopInstance(force=true) = %v, want success (already stopped) after a concurrent deregister", err)
	}

	// cmd.Wait() reaps the process: it returns promptly if SIGKILL was
	// wrongly delivered (the process ignores TERM but cannot ignore KILL),
	// or blocks — a signal-0 probe alone cannot make this distinction,
	// since it would also "succeed" against an unreaped zombie.
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case waitErr := <-done:
		t.Fatalf("process exited after its registration disappeared (SIGKILL was wrongly sent): %v", waitErr)
	case <-time.After(200 * time.Millisecond):
		// still running, as it must be.
	}
}

// TestStopInstanceForceNeverSignalsAfterIDReuseByARelaunch is the sharper
// version of the race above: id is not merely deregistered during force's
// blind window, it is claimed again by a distinct relaunch of the same
// sidecar — a fresh process, a fresh token, both registered under the
// exact id this stopInstance call is still working with. A re-check that
// only re-fetches and re-verifies the *current* registration cannot catch
// this: the relaunch verifies against its own new PID and token
// perfectly correctly. Only requiring the re-fetched PID and token to
// still equal what this call captured before it ever sent SIGTERM closes
// it. Neither the original (now-orphaned) process nor the relaunch may be
// signaled or deregistered by this call.
func TestStopInstanceForceNeverSignalsAfterIDReuseByARelaunch(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	originalCmd := registerLiveInstanceIgnoringTerm(t, "payment", projectDir, "payment", "original-token")

	// Same blind window as TestStopInstanceForceNeverSignalsAfterConcurrentDeregister:
	// timeout (50ms) < poll (200ms), so waitDeregistered's only check
	// happens near t=0 and it is asleep for the rest of its 200ms poll
	// interval when the relaunch below replaces the registration at
	// t=10ms. replaceRegistration reports failure through its return value
	// rather than t.Fatal, since it runs in this background goroutine —
	// t.Fatal there would only unwind the goroutine, not the test, and
	// could leave the test hanging on <-replaced forever; the error is
	// sent over the channel instead, and only the main test goroutine
	// below calls t.Fatal.
	type relaunchResult struct {
		proc *os.Process
		err  error
	}
	replaced := make(chan relaunchResult, 1)
	go func() {
		time.Sleep(10 * time.Millisecond)
		proc, err := replaceRegistration(t, "payment", projectDir, "payment", "relaunch-token")
		replaced <- relaunchResult{proc, err}
	}()

	if err := stopInstance("payment", true, 50*time.Millisecond, 200*time.Millisecond); err != nil {
		t.Fatalf("stopInstance(force=true) = %v, want success (already stopped) after id was reused by a relaunch", err)
	}
	result := <-replaced
	if result.err != nil {
		t.Fatalf("replaceRegistration() = %v, want success", result.err)
	}
	relaunched := result.proc

	// The original process must not have received SIGKILL. cmd.Wait()
	// reaps it: it returns promptly if SIGKILL landed (the process
	// ignores TERM but cannot ignore KILL), or blocks if it is still
	// genuinely running — a signal-0 probe alone cannot tell the two
	// apart from an unreaped zombie.
	done := make(chan error, 1)
	go func() { done <- originalCmd.Wait() }()
	select {
	case waitErr := <-done:
		t.Fatalf("original process exited after id was reused by a relaunch (SIGKILL was wrongly sent to the old pid): %v", waitErr)
	case <-time.After(200 * time.Millisecond):
		// still running, as it must be.
	}

	// The relaunch itself must be untouched too: still tracked, and still
	// alive.
	in, err := cliprocess.Get("payment")
	if err != nil {
		t.Fatalf("Get(%q) after the relaunch = %v, want the relaunch to still be tracked", "payment", err)
	}
	if in.PID != relaunched.Pid {
		t.Fatalf("tracked pid = %d, want the relaunch's own pid %d — something deregistered or replaced it", in.PID, relaunched.Pid)
	}
	if got := relaunched.Signal(syscall.Signal(0)); got != nil {
		t.Fatalf("the relaunch was signaled: probe = %v", got)
	}
}

// TestResolveSocketPathJoinsRelativePathAgainstProjectDir reproduces the
// reported bug directly: a declaration's ipc_socket_path is routinely
// relative (sidecar new's own default), and dialing it relative to
// whatever directory a CLI command happens to run from — not the project
// directory recorded for that instance — resolves to the wrong path
// entirely whenever the two differ.
func TestResolveSocketPathJoinsRelativePathAgainstProjectDir(t *testing.T) {
	got := resolveSocketPath("/some/project", filepath.Join(".qunerve", "run", "api.sock"))
	want := filepath.Join("/some/project", ".qunerve", "run", "api.sock")
	if got != want {
		t.Fatalf("resolveSocketPath() = %q, want %q", got, want)
	}
}

func TestCmdSidecarRmRemovesStoppedInstance(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	registerDeadInstance(t, "checkout", projectDir, "payment")

	if err := cmdSidecarRm([]string{"checkout"}); err != nil {
		t.Fatalf("cmdSidecarRm() = %v, want success", err)
	}
	if _, err := cliprocess.Get("checkout"); err == nil {
		t.Fatal("instance still tracked after rm")
	}
}

func TestCmdSidecarRmRefusesLiveInstance(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")
	registerLiveInstance(t, "payment", projectDir, "payment")

	if err := cmdSidecarRm([]string{"payment"}); err == nil {
		t.Fatal("cmdSidecarRm() = nil, want an error for a still-running instance")
	}
	if _, err := cliprocess.Get("payment"); err != nil {
		t.Fatalf("instance should still be tracked after a refused rm, got: %v", err)
	}
}

func TestCmdSidecarRmUnknownInstance(t *testing.T) {
	setRunDir(t)

	if err := cmdSidecarRm([]string{"does-not-exist"}); err == nil {
		t.Fatal("cmdSidecarRm() = nil, want an error for an unknown instance")
	}
}
