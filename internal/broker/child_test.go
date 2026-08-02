package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	brokerv1 "github.com/qunerve/qunerve/api/broker/v1"
	"github.com/qunerve/qunerve/internal/infra/cliprocess"
)

// setRunDir isolates cliprocess.BaseDir to a fresh temp directory per
// test, mirroring internal/infra/cliprocess's own test helper — broker child
// tests must never touch a real ~/.qunerve/run.
func setRunDir(t *testing.T) {
	t.Helper()
	t.Setenv(cliprocess.RunDirEnv, t.TempDir())
}

// controlSocketPath returns a fresh, short-prefixed path for a test's own
// control socket. A short /tmp prefix rather than t.TempDir() directly:
// the Unix domain socket path length limit (macOS's sun_path) is easy to
// exceed once a deeply nested test name is embedded in the path — the
// same workaround test/e2e and cmd/qunerve/sidecar's own control-socket
// tests already use.
func controlSocketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "qbrokerchild")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "control.sock")
}

// shrinkRegistrationTimings temporarily replaces the production
// registration poll interval/deadline with much smaller ones, restoring
// them on cleanup — tests that need waitForPendingRegistration to
// actually time out, or to retry a handful of times, should not have to
// wait out the real 5s production deadline to do it.
func shrinkRegistrationTimings(t *testing.T, interval, deadline time.Duration) {
	t.Helper()
	origInterval, origDeadline := registrationPollInterval, registrationWaitDeadline
	registrationPollInterval, registrationWaitDeadline = interval, deadline
	t.Cleanup(func() { registrationPollInterval, registrationWaitDeadline = origInterval, origDeadline })
}

// claimRealRegistration claims and finalizes id as a typed KindBroker
// registration against this test process's own PID, the way a real
// parent (cmd/qunerve/broker's `broker start`) would before spawning
// a child — via cliprocess.ClaimBroker/FinalizeBroker, which mint and
// persist the launch identifier waitForPendingRegistration/
// verifyRegistrationMatch check against. It returns that minted
// identifier, since — unlike the old hand-picked-string encoding this
// replaces — the caller cannot choose its value. meta's ProjectRoot,
// EffectiveConfigPath, ControlSocketPath, ConfigDigest, and
// DeploymentSecurityIdentity must all match whatever ChildArgs the test
// later passes to RunChild/verifyRegistrationMatch: since Finding 3,
// verifyRegistrationMatch compares every one of those fields, not merely
// ProjectRoot and LaunchIdentifier.
func claimRealRegistration(t *testing.T, id string, meta cliprocess.BrokerMetadata) string {
	t.Helper()
	h, launchID, err := cliprocess.ClaimBroker(context.Background(), id, func(context.Context, cliprocess.Instance) (bool, error) { return false, nil })
	if err != nil {
		t.Fatalf("ClaimBroker: %v", err)
	}
	if err := cliprocess.FinalizeBroker(h, os.Getpid(), meta); err != nil {
		t.Fatalf("FinalizeBroker: %v", err)
	}
	return launchID
}

// completeBrokerMetadata fills in whichever of ControlSocketPath,
// ConfigDigest, and DeploymentSecurityIdentity a test does not itself
// care about, with placeholder non-empty values — cliprocess.Get now
// refuses a finalized KindBroker registration missing any typed field
// (validateComplete), so every test claiming one must supply all of
// them, not merely the ones the test's own assertions inspect.
func completeBrokerMetadata(projectRoot, effectiveConfigPath string) cliprocess.BrokerMetadata {
	return cliprocess.BrokerMetadata{
		ProjectRoot:                projectRoot,
		EffectiveConfigPath:        effectiveConfigPath,
		ControlSocketPath:          "/run/qunerve-test/broker.sock",
		ConfigDigest:               "test-digest",
		DeploymentSecurityIdentity: "none",
	}
}

// TestWaitForPendingRegistrationTimesOutWhenNeverRegistered proves a
// genuinely bogus invocation (no cliprocess claim exists at all, and
// never will) is still refused — bounded by registrationWaitDeadline,
// not forever.
func TestWaitForPendingRegistrationTimesOutWhenNeverRegistered(t *testing.T) {
	setRunDir(t)
	shrinkRegistrationTimings(t, 5*time.Millisecond, 100*time.Millisecond)

	err := waitForPendingRegistration(ChildArgs{RegistrationID: "broker", ProjectRoot: "/p", LaunchIdentifier: "tok"})
	if !errors.Is(err, ErrNoPendingRegistration) {
		t.Fatalf("err = %v, want ErrNoPendingRegistration", err)
	}
}

// TestWaitForPendingRegistrationSucceedsAfterDelayedFinalize is the
// regression for the registration race: the parent claims first, and
// only calls Finalize after exec.Cmd.Start() has returned with the
// child's real PID — a real gap this test reproduces by delaying
// Finalize — so a child reaching RunChild first must retry rather than
// refuse immediately.
func TestWaitForPendingRegistrationSucceedsAfterDelayedFinalize(t *testing.T) {
	setRunDir(t)
	shrinkRegistrationTimings(t, 5*time.Millisecond, 2*time.Second)

	h, launchID, err := cliprocess.ClaimBroker(context.Background(), "broker", func(context.Context, cliprocess.Instance) (bool, error) { return false, nil })
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		time.Sleep(100 * time.Millisecond)
		meta := completeBrokerMetadata("/p", "/effective.conf")
		cliprocess.FinalizeBroker(h, os.Getpid(), meta) //nolint:errcheck // test setup
	}()

	err = waitForPendingRegistration(ChildArgs{
		RegistrationID: "broker", ProjectRoot: "/p", LaunchIdentifier: launchID, EffectiveConfigPath: "/effective.conf",
		ControlSocketPath: "/run/qunerve-test/broker.sock", ConfigDigest: "test-digest", DeploymentSecurityIdentity: "none",
	})
	if err != nil {
		t.Fatalf("waitForPendingRegistration() = %v, want success once Finalize eventually runs", err)
	}
}

func TestVerifyRegistrationMatchRefusesWrongPID(t *testing.T) {
	setRunDir(t)
	h, launchID, err := cliprocess.ClaimBroker(context.Background(), "broker", func(context.Context, cliprocess.Instance) (bool, error) { return false, nil })
	if err != nil {
		t.Fatal(err)
	}
	// A PID that is not this test process's own — verifyRegistrationMatch
	// must not accept a registration claimed for a different process.
	wrongPID := os.Getpid() + 1
	meta := completeBrokerMetadata("/p", "/effective.conf")
	if err := cliprocess.FinalizeBroker(h, wrongPID, meta); err != nil {
		t.Fatal(err)
	}
	in, err := cliprocess.Get("broker")
	if err != nil {
		t.Fatal(err)
	}

	err = verifyRegistrationMatch(in, ChildArgs{RegistrationID: "broker", ProjectRoot: "/p", LaunchIdentifier: launchID})
	if !errors.Is(err, ErrNoPendingRegistration) {
		t.Fatalf("err = %v, want ErrNoPendingRegistration", err)
	}
}

// matchingChildArgs is the ChildArgs form of completeBrokerMetadata's
// registration: since Finding 3, verifyRegistrationMatch compares every
// typed field, so a test asserting on one field's mismatch (or match)
// must still supply the others exactly as registered, or it would fail
// for the wrong reason.
func matchingChildArgs(id, projectRoot, effectiveConfigPath, launchIdentifier string) ChildArgs {
	return ChildArgs{
		RegistrationID: id, ProjectRoot: projectRoot, EffectiveConfigPath: effectiveConfigPath, LaunchIdentifier: launchIdentifier,
		ControlSocketPath: "/run/qunerve-test/broker.sock", ConfigDigest: "test-digest", DeploymentSecurityIdentity: "none",
	}
}

func TestVerifyRegistrationMatchRefusesMismatchedArgs(t *testing.T) {
	setRunDir(t)
	launchID := claimRealRegistration(t, "broker", completeBrokerMetadata("/real/project", "/effective.conf"))
	in, err := cliprocess.Get("broker")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		args ChildArgs
	}{
		{"wrong project root", matchingChildArgs("broker", "/other/project", "/effective.conf", launchID)},
		{"wrong launch identifier", matchingChildArgs("broker", "/real/project", "/effective.conf", "wrong-token")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyRegistrationMatch(in, tc.args); !errors.Is(err, ErrNoPendingRegistration) {
				t.Fatalf("err = %v, want ErrNoPendingRegistration", err)
			}
		})
	}
}

func TestVerifyRegistrationMatchAcceptsMatchingRegistration(t *testing.T) {
	setRunDir(t)
	launchID := claimRealRegistration(t, "broker", completeBrokerMetadata("/real/project", "/effective.conf"))
	in, err := cliprocess.Get("broker")
	if err != nil {
		t.Fatal(err)
	}

	err = verifyRegistrationMatch(in, matchingChildArgs("broker", "/real/project", "/effective.conf", launchID))
	if err != nil {
		t.Fatalf("verifyRegistrationMatch() = %v, want success for a real, matching registration", err)
	}
}

// TestVerifyRegistrationMatchRefusesMismatchedEffectiveConfigPath is
// Finding 3's regression: a registration recorded against one
// effective-config path must not verify against ChildArgs naming a
// different one — the case a config edit landing between the parent's
// claim and its own Finalize (or between two racing launches) would
// otherwise produce.
func TestVerifyRegistrationMatchRefusesMismatchedEffectiveConfigPath(t *testing.T) {
	setRunDir(t)
	launchID := claimRealRegistration(t, "broker", completeBrokerMetadata("/real/project", "/effective.conf"))
	in, err := cliprocess.Get("broker")
	if err != nil {
		t.Fatal(err)
	}

	err = verifyRegistrationMatch(in, ChildArgs{
		RegistrationID: "broker", ProjectRoot: "/real/project", LaunchIdentifier: launchID, EffectiveConfigPath: "/different-effective.conf",
	})
	if !errors.Is(err, ErrNoPendingRegistration) {
		t.Fatalf("err = %v, want ErrNoPendingRegistration for a mismatched effective-config path", err)
	}
}

// TestWaitForPendingRegistrationSurfacesNonNotFoundErrorsImmediately is
// the regression for over-broad retrying: waitForPendingRegistration must
// distinguish "not yet registered" (cliprocess.ErrNotFound — worth
// retrying, since the parent's Finalize genuinely has not landed yet)
// from a real failure reading the run directory, which polling for the
// full deadline can never fix and should not delay reporting. This forces
// a real, non-ErrNotFound failure — the run directory made unreadable —
// and proves it returns promptly rather than only after
// registrationWaitDeadline elapses.
func TestWaitForPendingRegistrationSurfacesNonNotFoundErrorsImmediately(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions; this test cannot force a read failure")
	}
	runDir := t.TempDir()
	t.Setenv(cliprocess.RunDirEnv, runDir)
	shrinkRegistrationTimings(t, 5*time.Millisecond, 5*time.Second)

	if err := os.Chmod(runDir, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(runDir, 0o700) }) // restore so t.TempDir() can clean up

	done := make(chan error, 1)
	go func() {
		done <- waitForPendingRegistration(ChildArgs{RegistrationID: "broker", ProjectRoot: "/p", LaunchIdentifier: "tok"})
	}()

	select {
	case err := <-done:
		if !errors.Is(err, ErrNoPendingRegistration) {
			t.Fatalf("err = %v, want ErrNoPendingRegistration", err)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("waitForPendingRegistration did not return promptly for a non-ErrNotFound failure — it may be retrying every error, not just absence")
	}
}

// TestWaitReadyOrStopSucceedsWhenServerBecomesReady proves the success
// path: a real, started Service reports ready before StartupDeadline, and
// waitReadyOrStop returns nil rather than mistaking that for a fatal or
// stop condition.
func TestWaitReadyOrStopSucceedsWhenServerBecomesReady(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: -1\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")
	projectDir := resolved.BrokerRenderSnapshot().ProjectDir
	effectivePath := filepath.Join(projectDir, ".qunerve", "run", "broker-effective.conf")

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	svc, err := NewService(effectivePath, projectDir, io.Discard)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	svc.Start()
	t.Cleanup(func() {
		svc.Shutdown()
		svc.WaitForShutdown(5 * time.Second)
	})

	if err := waitReadyOrStop(svc, make(chan os.Signal), 5*time.Second); err != nil {
		t.Fatalf("waitReadyOrStop() = %v, want success", err)
	}
}

// TestWaitReadyOrStopReturnsFatalErrorOnListenerCollision forces a real
// fatal condition — the same listener collision service_test.go's own
// Fatal test uses — and proves waitReadyOrStop reports it through its
// dedicated Fatal() branch, quickly, rather than only noticing anything
// is wrong once the generic StartupDeadline elapses. Asserting the
// specific "fatal error" message (not just a non-nil error) is what
// actually distinguishes the two: ReadyForConnections itself also
// returns false, and therefore also a non-nil error, once its own
// deadline passes — a bare err != nil check would pass identically
// whether or not the Fatal branch fired at all.
func TestWaitReadyOrStopReturnsFatalErrorOnListenerCollision(t *testing.T) {
	port := freePort(t)

	first := startedService(t, port)
	first.Start()
	t.Cleanup(func() {
		first.Shutdown()
		first.WaitForShutdown(5 * time.Second)
	})
	if err := waitReadyOrStop(first, make(chan os.Signal), 5*time.Second); err != nil {
		t.Fatalf("first server: waitReadyOrStop() = %v, want success", err)
	}

	second := startedService(t, port)
	second.Start()

	done := make(chan error, 1)
	go func() { done <- waitReadyOrStop(second, make(chan os.Signal), 5*time.Second) }()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "fatal error") {
			t.Fatalf("waitReadyOrStop() = %v, want an error mentioning \"fatal error\"", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waitReadyOrStop() did not return promptly after a real listener collision — the Fatal() branch likely did not fire")
	}
}

// TestWaitReadyOrStopReturnsStoppedWhenSignaledBeforeReady proves signal
// handling is part of the readiness race itself, not something only
// consulted afterward: with svc.Start() never called, ReadyForConnections
// can never become true, so the only way this call can return before
// StartupDeadline is through the pre-loaded sigChan.
func TestWaitReadyOrStopReturnsStoppedWhenSignaledBeforeReady(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: -1\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")
	projectDir := resolved.BrokerRenderSnapshot().ProjectDir
	effectivePath := filepath.Join(projectDir, ".qunerve", "run", "broker-effective.conf")

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	svc, err := NewService(effectivePath, projectDir, io.Discard)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	// svc.Start() is deliberately never called.

	sigChan := make(chan os.Signal, 1)
	sigChan <- syscall.SIGTERM

	done := make(chan error, 1)
	go func() { done <- waitReadyOrStop(svc, sigChan, 5*time.Second) }()

	select {
	case err := <-done:
		if !errors.Is(err, errStoppedDuringStartup) {
			t.Fatalf("waitReadyOrStop() = %v, want errStoppedDuringStartup", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waitReadyOrStop did not return promptly for a pre-signaled stop")
	}
}

// TestWaitReadyOrStopReturnsTimeoutErrorWhenNeverReady is the genuine
// startup-timeout case, distinct from both the Fatal and the
// stop-signal branches: with svc.Start() never called, the server can
// never report ready and — unlike a listener collision — nothing ever
// calls Fatalf either, so the only way this call can return is the
// deadline itself elapsing. A short deadline is passed directly, rather
// than shrinking the package-level StartupDeadline var, since
// waitReadyOrStop takes its deadline as an explicit argument.
func TestWaitReadyOrStopReturnsTimeoutErrorWhenNeverReady(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: -1\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")
	projectDir := resolved.BrokerRenderSnapshot().ProjectDir
	effectivePath := filepath.Join(projectDir, ".qunerve", "run", "broker-effective.conf")

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	svc, err := NewService(effectivePath, projectDir, io.Discard)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	// svc.Start() is deliberately never called.

	err = waitReadyOrStop(svc, make(chan os.Signal), 100*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "did not become ready") {
		t.Fatalf("waitReadyOrStop() = %v, want a \"did not become ready\" timeout error", err)
	}
}

// TestShutdownDeadlineIsTenSeconds pins ShutdownDeadline to the
// ten-second bound on graceful shutdown that startup rollback and
// `broker stop`'s own wait for exit share — a regression guard against
// it silently drifting back to some other value.
func TestShutdownDeadlineIsTenSeconds(t *testing.T) {
	if ShutdownDeadline != 10*time.Second {
		t.Fatalf("ShutdownDeadline = %s, want 10s", ShutdownDeadline)
	}
}

// TestShutdownAndWaitReleasesAnAlreadyBoundListener proves
// shutdownAndWait actually tears a started service down, not merely that
// it returns: after it completes, the port the service bound must be
// free again.
func TestShutdownAndWaitReleasesAnAlreadyBoundListener(t *testing.T) {
	port := freePort(t)
	svc := startedService(t, port)
	svc.Start()
	if err := waitReadyOrStop(svc, make(chan os.Signal), 5*time.Second); err != nil {
		t.Fatalf("waitReadyOrStop() = %v, want success", err)
	}

	if err := shutdownAndWait(svc); err != nil {
		t.Fatalf("shutdownAndWait() = %v, want success", err)
	}

	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("port %d was not released after shutdownAndWait: %v", port, err)
	}
	l.Close()
}

// TestHandleStartupFailureShutsDownAnAlreadyStartedService is the
// regression for RunChild's original bug: a startup failure returned
// immediately without ever calling Shutdown, leaking whatever Start had
// already bound. Here the service is genuinely started and made ready
// first — proving something real was actually up — before
// handleStartupFailure is called with an unrelated simulated error, and
// the port must be free again afterward.
func TestHandleStartupFailureShutsDownAnAlreadyStartedService(t *testing.T) {
	port := freePort(t)
	svc := startedService(t, port)
	svc.Start()
	if err := waitReadyOrStop(svc, make(chan os.Signal), 5*time.Second); err != nil {
		t.Fatalf("waitReadyOrStop() = %v, want success", err)
	}

	simulated := errors.New("simulated startup failure")
	err := handleStartupFailure(svc, nil, simulated, io.Discard)
	if !errors.Is(err, simulated) {
		t.Fatalf("handleStartupFailure() = %v, want %v", err, simulated)
	}

	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("port %d was not released after handleStartupFailure: %v", port, err)
	}
	l.Close()
}

// TestHandleStartupFailureTreatsStoppedDuringStartupAsSuccess proves the
// other half of handleStartupFailure's contract: errStoppedDuringStartup
// means an operator asked to stop before the server became ready, not a
// failure, so RunChild must not report it as one even though it still
// runs the same graceful shutdown.
func TestHandleStartupFailureTreatsStoppedDuringStartupAsSuccess(t *testing.T) {
	port := freePort(t)
	svc := startedService(t, port)
	svc.Start()
	if err := waitReadyOrStop(svc, make(chan os.Signal), 5*time.Second); err != nil {
		t.Fatalf("waitReadyOrStop() = %v, want success", err)
	}

	if err := handleStartupFailure(svc, nil, errStoppedDuringStartup, io.Discard); err != nil {
		t.Fatalf("handleStartupFailure() = %v, want nil for errStoppedDuringStartup", err)
	}
}

// startNetListener occupies port on 127.0.0.1 with a plain TCP listener —
// enough on its own to make nats-server's listener bind fail, without
// needing a second broker Service.
func startNetListener(t *testing.T, port int) {
	t.Helper()
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
}

func TestRunChildRefusesWithoutPendingRegistration(t *testing.T) {
	setRunDir(t)
	shrinkRegistrationTimings(t, 5*time.Millisecond, 100*time.Millisecond)

	err := RunChild(ChildArgs{
		RegistrationID:   "broker",
		ProjectRoot:      "/does/not/matter",
		LaunchIdentifier: "tok",
	}, io.Discard)
	if !errors.Is(err, ErrNoPendingRegistration) {
		t.Fatalf("RunChild() = %v, want ErrNoPendingRegistration", err)
	}
}

// TestRunChildDeregistersAndReturnsErrorOnStartupFailure exercises
// RunChild end to end through its startup phase — registration check,
// independent parse, server construction and Start, and the fatal path
// inside waitReadyOrStop — without ever reaching its blocking
// post-readiness wait (occupying the configured port makes the embedded
// server fail during Start, before it can ever become ready), and proves
// the deferred cleanup still runs on that early return.
func TestRunChildDeregistersAndReturnsErrorOnStartupFailure(t *testing.T) {
	setRunDir(t)
	port := freePort(t)
	startNetListener(t, port)

	resolved := validateFixture(t, fmt.Sprintf("host: 127.0.0.1\nport: %d\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n", port))
	projectDir := resolved.BrokerRenderSnapshot().ProjectDir
	effectivePath := filepath.Join(projectDir, ".qunerve", "run", "broker-effective.conf")

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	digest, err := ConfigDigest(NewWorkspace(projectDir))
	if err != nil {
		t.Fatalf("ConfigDigest: %v", err)
	}
	socketPath := controlSocketPath(t)
	launchID := claimRealRegistration(t, "broker", cliprocess.BrokerMetadata{
		ProjectRoot: projectDir, EffectiveConfigPath: effectivePath, ControlSocketPath: socketPath,
		ConfigDigest: digest, DeploymentSecurityIdentity: "none",
	})

	done := make(chan error, 1)
	go func() {
		done <- RunChild(ChildArgs{
			RegistrationID:             "broker",
			ProjectRoot:                projectDir,
			EffectiveConfigPath:        effectivePath,
			ControlSocketPath:          socketPath,
			LaunchIdentifier:           launchID,
			ConfigDigest:               digest,
			DeploymentSecurityIdentity: "none",
		}, io.Discard)
	}()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "fatal error") {
			t.Fatalf("RunChild() = %v, want an error mentioning \"fatal error\"", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunChild did not return promptly — it may be blocked in its signal-handling loop instead of failing during startup")
	}

	if _, getErr := cliprocess.Get("broker"); getErr == nil {
		t.Error("RunChild left the registration behind after returning; cleanup should have run")
	}
}

// TestRunChildRefusesWhenEffectiveConfigChangedSinceRegistration is
// Finding 3's regression for the other half of the fix: RunChild must
// compare args.ConfigDigest against Service.ConfigDigest — the digest
// nats-server itself computed from the one read NewService actually
// parsed, inside server.ProcessConfigFile — rather than trusting the
// registered argument at face value, and rather than recomputing a
// second, independent digest from its own separate read of the same
// path (which would only narrow, not close, the race: a write could
// still land between that second read and NewService's own). Comparing
// against the exact parse NewService produced closes the gap entirely,
// since there is only one read left to race against. Here the effective
// config file is edited after registration but before RunChild is ever
// invoked — the same file-edit race, made deterministic — and RunChild
// must refuse rather than start the embedded server against content no
// one registered.
func TestRunChildRefusesWhenEffectiveConfigChangedSinceRegistration(t *testing.T) {
	setRunDir(t)

	resolved := validateFixture(t, "host: 127.0.0.1\nport: -1\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")
	projectDir := resolved.BrokerRenderSnapshot().ProjectDir
	effectivePath := filepath.Join(projectDir, ".qunerve", "run", "broker-effective.conf")

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	registeredDigest, err := ConfigDigest(NewWorkspace(projectDir))
	if err != nil {
		t.Fatalf("ConfigDigest: %v", err)
	}
	socketPath := controlSocketPath(t)
	launchID := claimRealRegistration(t, "broker", cliprocess.BrokerMetadata{
		ProjectRoot: projectDir, EffectiveConfigPath: effectivePath, ControlSocketPath: socketPath,
		ConfigDigest: registeredDigest, DeploymentSecurityIdentity: "none",
	})

	// Simulates an edit landing after the parent computed its digest and
	// finalized the registration, but before this process ever parses the
	// file — a real gap this test reproduces deterministically instead of
	// racing it.
	original, err := os.ReadFile(effectivePath)
	if err != nil {
		t.Fatal(err)
	}
	// A real content change, not merely a comment: ConfigDigest hashes the
	// parser's fully resolved output (conf.ParseFileWithChecksDigest), which
	// discards comments entirely, so appending one would not actually
	// change the digest this test needs to move.
	if err := os.WriteFile(effectivePath, append(original, []byte("\nmax_payload: 2000000\n")...), 0o600); err != nil {
		t.Fatal(err)
	}

	err = RunChild(ChildArgs{
		RegistrationID:             "broker",
		ProjectRoot:                projectDir,
		EffectiveConfigPath:        effectivePath,
		ControlSocketPath:          socketPath,
		LaunchIdentifier:           launchID,
		ConfigDigest:               registeredDigest,
		DeploymentSecurityIdentity: "none",
	}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "effective config changed") {
		t.Fatalf("RunChild() = %v, want an error mentioning \"effective config changed\"", err)
	}

	if _, getErr := cliprocess.Get("broker"); getErr == nil {
		t.Error("RunChild left the registration behind after refusing a changed config; cleanup should have run")
	}
}

// TestRunChildRefusesWithoutValidControlSocketPath proves a control
// socket bind failure is treated as a real startup failure — RunChild
// must not silently proceed to start the embedded NATS server with no
// control socket ever listening.
func TestRunChildRefusesWithoutValidControlSocketPath(t *testing.T) {
	setRunDir(t)

	resolved := validateFixture(t, "host: 127.0.0.1\nport: -1\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")
	projectDir := resolved.BrokerRenderSnapshot().ProjectDir
	effectivePath := filepath.Join(projectDir, ".qunerve", "run", "broker-effective.conf")

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	digest, err := ConfigDigest(NewWorkspace(projectDir))
	if err != nil {
		t.Fatalf("ConfigDigest: %v", err)
	}
	// A non-empty but invalid control-socket path: net.Listen("unix", ...)
	// rejects a path exceeding the platform's sun_path length limit
	// (~104 bytes on macOS). Deliberately not "" — since Get now refuses
	// a finalized KindBroker registration missing any typed field
	// (validateComplete), the registration itself must carry a real,
	// non-empty control-socket path, so the failure this test exercises
	// must come from the bind itself, not from an incomplete
	// registration being refused earlier.
	invalidSocketPath := "/tmp/" + strings.Repeat("x", 200) + "/broker.sock"
	meta := cliprocess.BrokerMetadata{
		ProjectRoot: projectDir, EffectiveConfigPath: effectivePath, ControlSocketPath: invalidSocketPath,
		ConfigDigest: digest, DeploymentSecurityIdentity: "none",
	}
	launchID := claimRealRegistration(t, "broker", meta)

	err = RunChild(ChildArgs{
		RegistrationID:             "broker",
		ProjectRoot:                projectDir,
		EffectiveConfigPath:        effectivePath,
		ControlSocketPath:          invalidSocketPath,
		LaunchIdentifier:           launchID,
		ConfigDigest:               digest,
		DeploymentSecurityIdentity: "none",
	}, io.Discard)
	// "bind control socket", not merely "control socket": the latter would
	// also match validateComplete's own "missing control socket path"
	// message, which would let this test pass even if it were exercising
	// the wrong failure (an incomplete registration refused before ever
	// reaching Listen) rather than the real bind failure it claims to.
	if err == nil || !strings.Contains(err.Error(), "bind control socket") {
		t.Fatalf("RunChild() = %v, want an error mentioning \"bind control socket\"", err)
	}
}

// TestRunChildRespondsToControlSocketShutdown exercises the complete child
// control path: it runs a real RunChild to a fully ready state, dials its
// control socket, confirms
// Status reports process/NATS/JetStream all ready — not merely that the
// socket answers at all — then calls Shutdown over that same socket and
// proves RunChild returns success promptly, exactly as it would for an
// OS termination signal.
func TestRunChildRespondsToControlSocketShutdown(t *testing.T) {
	setRunDir(t)
	port := freePort(t)

	resolved := validateFixture(t, fmt.Sprintf("host: 127.0.0.1\nport: %d\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n", port))
	projectDir := resolved.BrokerRenderSnapshot().ProjectDir
	effectivePath := filepath.Join(projectDir, ".qunerve", "run", "broker-effective.conf")

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	digest, err := ConfigDigest(NewWorkspace(projectDir))
	if err != nil {
		t.Fatalf("ConfigDigest: %v", err)
	}

	socketPath := controlSocketPath(t)
	launchID := claimRealRegistration(t, "broker", cliprocess.BrokerMetadata{
		ProjectRoot: projectDir, EffectiveConfigPath: effectivePath, ControlSocketPath: socketPath,
		ConfigDigest: digest, DeploymentSecurityIdentity: "none",
	})

	done := make(chan error, 1)
	go func() {
		done <- RunChild(ChildArgs{
			RegistrationID:             "broker",
			ProjectRoot:                projectDir,
			EffectiveConfigPath:        effectivePath,
			ControlSocketPath:          socketPath,
			LaunchIdentifier:           launchID,
			ConfigDigest:               digest,
			DeploymentSecurityIdentity: "none",
		}, io.Discard)
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(socketPath); statErr == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	conn, err := DialControlSocket(socketPath)
	if err != nil {
		t.Fatalf("DialControlSocket: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	client := brokerv1.NewBrokerControlClient(conn)

	// RunChild runs in-process in this test (no real re-exec), so its own
	// identity's PID is this test process's own.
	callerIdentity := &brokerv1.Identity{
		ServiceKind:                "broker",
		Pid:                        int32(os.Getpid()),
		LaunchIdentifier:           launchID,
		ConfigDigest:               digest,
		DeploymentSecurityIdentity: "none",
	}

	var status *brokerv1.StatusResponse
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		status, err = client.Status(ctx, &brokerv1.StatusRequest{Identity: callerIdentity})
		cancel()
		if err == nil &&
			status.Process == brokerv1.ProcessState_PROCESS_STATE_RUNNING &&
			status.Nats == brokerv1.NATSState_NATS_STATE_READY &&
			status.Jetstream == brokerv1.JetStreamState_JETSTREAM_STATE_READY {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("Status() = %v, want success", err)
	}
	if status.Process != brokerv1.ProcessState_PROCESS_STATE_RUNNING {
		t.Errorf("Process = %v, want PROCESS_STATE_RUNNING", status.Process)
	}
	if status.Nats != brokerv1.NATSState_NATS_STATE_READY {
		t.Errorf("Nats = %v, want NATS_STATE_READY", status.Nats)
	}
	if status.Jetstream != brokerv1.JetStreamState_JETSTREAM_STATE_READY {
		t.Errorf("Jetstream = %v, want JETSTREAM_STATE_READY", status.Jetstream)
	}
	if status.Identity == nil || status.Identity.ConfigDigest != digest {
		t.Errorf("Identity = %+v, want ConfigDigest %q", status.Identity, digest)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err := client.Shutdown(ctx, &brokerv1.ShutdownRequest{Identity: callerIdentity}); err != nil {
		t.Fatalf("Shutdown() = %v, want success", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunChild() = %v, want nil after a control-socket Shutdown", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunChild did not return after a control-socket Shutdown")
	}
}

// TestRunChildSelfShutsDownWhenResourcesNeverBecomeReady is the
// regression for waiting on resource bootstrap indefinitely: once
// NATS/JetStream readiness succeeds but nothing ever calls
// SetResourcesState, RunChild must not block forever waiting for a
// parent that (in this test) never shows up — it must time out, report a
// real error, and still gracefully shut the embedded server down and
// release its registration, exactly like any other startup failure.
func TestRunChildSelfShutsDownWhenResourcesNeverBecomeReady(t *testing.T) {
	orig := StartupDeadline
	StartupDeadline = time.Second
	t.Cleanup(func() { StartupDeadline = orig })

	setRunDir(t)
	port := freePort(t)

	resolved := validateFixture(t, fmt.Sprintf("host: 127.0.0.1\nport: %d\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n", port))
	projectDir := resolved.BrokerRenderSnapshot().ProjectDir
	effectivePath := filepath.Join(projectDir, ".qunerve", "run", "broker-effective.conf")

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	digest, err := ConfigDigest(NewWorkspace(projectDir))
	if err != nil {
		t.Fatalf("ConfigDigest: %v", err)
	}
	socketPath := controlSocketPath(t)
	launchID := claimRealRegistration(t, "broker", cliprocess.BrokerMetadata{
		ProjectRoot: projectDir, EffectiveConfigPath: effectivePath, ControlSocketPath: socketPath,
		ConfigDigest: digest, DeploymentSecurityIdentity: "none",
	})

	done := make(chan error, 1)
	go func() {
		done <- RunChild(ChildArgs{
			RegistrationID:             "broker",
			ProjectRoot:                projectDir,
			EffectiveConfigPath:        effectivePath,
			ControlSocketPath:          socketPath,
			LaunchIdentifier:           launchID,
			ConfigDigest:               digest,
			DeploymentSecurityIdentity: "none",
		}, io.Discard)
	}()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "resources") {
			t.Fatalf("RunChild() = %v, want an error mentioning \"resources\"", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RunChild did not return after the resource-readiness deadline elapsed")
	}

	if _, getErr := cliprocess.Get("broker"); getErr == nil {
		t.Error("RunChild left the registration behind after returning; cleanup should have run")
	}

	// The embedded server must actually have been shut down — the port it
	// bound must be free again.
	l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("port %d was not released after RunChild returned: %v", port, err)
	}
	l.Close()
}

// TestRemovePIDFileIfMatchesRemovesOnlyItsOwnPID is the non-blocker
// regression for broker.pid's lifecycle: it must be removed once the
// process that wrote it exits, but only if it still names that exact
// PID — never a replacement launch's PID file this process's own late
// cleanup happens to race after exiting.
func TestRemovePIDFileIfMatchesRemovesOnlyItsOwnPID(t *testing.T) {
	dir := t.TempDir()
	ws := NewWorkspace(dir)
	if err := os.MkdirAll(ws.BrokerDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(ws.PIDPath(), []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	removePIDFileIfMatches(ws, 999) // a different PID: must not remove
	if _, err := os.Stat(ws.PIDPath()); err != nil {
		t.Fatalf("removePIDFileIfMatches removed broker.pid for a non-matching PID: %v", err)
	}

	removePIDFileIfMatches(ws, 12345) // its own PID: must remove
	if _, err := os.Stat(ws.PIDPath()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("removePIDFileIfMatches did not remove broker.pid for its own matching PID: err = %v", err)
	}
}
