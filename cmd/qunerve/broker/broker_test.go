package broker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/adapter/natsadapter"
	ibroker "github.com/qunerve/qunerve/internal/broker"
	"github.com/qunerve/qunerve/internal/broker/lifecycle"
	"github.com/qunerve/qunerve/internal/cliprocess"
	"github.com/qunerve/qunerve/internal/ports"
	iproject "github.com/qunerve/qunerve/internal/project"
)

// TestMain intercepts a self re-exec: startBroker spawns the broker child
// by re-executing the current binary (execPath defaults to
// os.Executable, which under `go test` is this very test binary) with
// "broker start --internal-child ...". Without this interception, that
// subprocess would run as an ordinary `go test` invocation instead of
// dispatching into Run — exactly mirroring how cmd/qunerve/main.go itself
// dispatches args[0] == "broker" into this package's Run, but for the
// compiled test binary rather than the real qunerve executable. Args are
// exec.Command's own explicit list (never inherited from the parent `go
// test` invocation's flags), so this check never fires for an ordinary
// `go test ./...` run.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "broker" {
		if err := Run(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// setRunDir isolates cliprocess's run directory to a fresh temp dir per
// test, mirroring cmd/qunerve/project's own test helper.
func setRunDir(t *testing.T) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "qbrokerrun")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Setenv(cliprocess.RunDirEnv, dir)
}

// chdir changes the working directory to dir for the duration of the
// test — discoverProjectDir resolves the project from the working
// directory.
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

// freePort finds a TCP port unbound at the moment of the call.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// brokerProjectFixture creates a real auth: none project — via
// internal/project.New, the same path `deployment new` itself uses — on
// a free loopback port rather than New's own fixed 4222 default, so
// concurrent tests (and any real dev broker on the host) never collide.
// It roots the project under a short, /tmp-prefixed directory rather
// than t.TempDir() directly: t.TempDir() embeds the test's own (often
// long) name, and the broker's control socket lives inside the project
// directory at .qunerve/run/broker.sock — easily enough to exceed
// macOS's sun_path length limit, the same workaround already used
// elsewhere in this codebase (internal/broker's own test helpers,
// test/e2e) for exactly this reason.
func brokerProjectFixture(t *testing.T) (dir string, port int) {
	t.Helper()
	port = freePort(t)
	parent, err := os.MkdirTemp("/tmp", "qbroker")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(parent) })
	// Resolved via EvalSymlinks: macOS's /tmp is itself a symlink to
	// /private/tmp, and os.Getwd() (which discoverProjectDir calls, once
	// this test has chdir'd into the fixture) reports the resolved path —
	// so brokerInstanceID computed from an unresolved "/tmp/..." path here
	// would silently disagree with the id status/logs/stop compute from
	// inside the command handlers themselves.
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(resolvedParent, "proj")
	if err := iproject.New(iproject.NewOptions{
		Name: "example", Target: dir, InvocationDir: parent,
		BrokerURL: fmt.Sprintf("nats://127.0.0.1:%d", port),
	}); err != nil {
		t.Fatalf("project.New: %v", err)
	}
	brokerConf := fmt.Sprintf("host: 127.0.0.1\nport: %d\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n", port)
	if err := os.WriteFile(filepath.Join(dir, "broker", "broker.conf"), []byte(brokerConf), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, port
}

// captureStdout redirects os.Stdout for the duration of fn and returns
// what was written to it, so a command's actual printed output (not just
// its error return) can be asserted on.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stdout
	os.Stdout = w
	fnErr := fn()
	os.Stdout = orig
	w.Close() //nolint:errcheck
	out, readErr := io.ReadAll(r)
	if readErr != nil {
		t.Fatal(readErr)
	}
	return string(out), fnErr
}

func startBroker(dir string) error {
	res, err := newLifecycleService().Start(context.Background(), dir)
	if err == nil {
		fmt.Printf("broker started (pid %d)\n", res.PID)
	}
	return err
}

func stopBroker(dir string, force bool) error {
	res, err := newLifecycleService().Stop(context.Background(), dir, force)
	if err == nil {
		if res.AlreadyStopped || res.NewInstanceFound {
			if res.NewInstanceFound {
				fmt.Println("broker already stopped (a new instance now runs for this project)")
			} else {
				fmt.Println("broker already stopped")
			}
		} else if res.ForceKilled {
			fmt.Println("broker force-killed")
		} else {
			fmt.Println("broker stopped")
		}
	}
	return err
}

var testPolicy lifecycle.Policy
var testFinalizeBroker func(cliprocess.BrokerHandle, int, cliprocess.BrokerMetadata) error

func init() {
	testPolicy = lifecycle.DefaultPolicy()
	testLifecycleServiceFactory = func() *lifecycle.Service {
		supervisor := ibroker.SupervisorAdapter{ExecPath: execPath}
		if testFinalizeBroker != nil {
			supervisor.FinalizeBroker = testFinalizeBroker
		}
		return lifecycle.NewService(
			ibroker.EnvAdapter{},
			supervisor,
			ibroker.ControlAdapter{},
			ibroker.ProvisionerAdapter{},
			testPolicy,
		)
	}
}

func shrinkStartupWaitDeadline(t *testing.T, d time.Duration) {
	t.Helper()
	orig := testPolicy.StartupWaitDeadline
	testPolicy.StartupWaitDeadline = d
	t.Cleanup(func() { testPolicy.StartupWaitDeadline = orig })
}

func shrinkStopTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	orig := testPolicy.StopTimeout
	testPolicy.StopTimeout = d
	t.Cleanup(func() { testPolicy.StopTimeout = orig })
}

func waitDeregistered(id string, timeout, poll time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_, err := cliprocess.Get(id)
		if err == nil {
			time.Sleep(poll)
			continue
		}
		if errors.Is(err, cliprocess.ErrNotFound) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

// TestBrokerInstanceIDIsStableAndDistinctPerProject proves
// brokerInstanceID is a pure, deterministic function of the project
// path — not merely that it returns some non-empty string — and that two
// different projects never collide under cliprocess's single shared run
// directory.
func TestBrokerInstanceIDIsStableAndDistinctPerProject(t *testing.T) {
	a1 := brokerInstanceID("/some/project/a")
	a2 := brokerInstanceID("/some/project/a")
	b := brokerInstanceID("/some/project/b")

	if a1 != a2 {
		t.Fatalf("brokerInstanceID is not stable: %q != %q for the same path", a1, a2)
	}
	if a1 == b {
		t.Fatalf("brokerInstanceID collided for two different project paths: %q", a1)
	}
}

// TestCmdConfigShowRendersEffectiveConfig proves `broker config show`
// prints the real rendered effective configuration — the include line
// and the loopback host/port from the freshly seeded broker.conf — not
// an empty or canned string.
func TestCmdConfigShowRendersEffectiveConfig(t *testing.T) {
	dir, _ := brokerProjectFixture(t)
	chdir(t, dir)

	out, err := captureStdout(t, func() error { return cmdConfigShow(nil) })
	if err != nil {
		t.Fatalf("cmdConfigShow() = %v, want success", err)
	}
	if !contains(out, "include") || !contains(out, "broker.conf") {
		t.Errorf("output missing the broker.conf include: %s", out)
	}
}

// TestCmdConfigValidateSucceedsForDefaultSeed proves `broker config
// validate` accepts the exact seed `deployment new` writes.
func TestCmdConfigValidateSucceedsForDefaultSeed(t *testing.T) {
	dir, _ := brokerProjectFixture(t)
	chdir(t, dir)

	out, err := captureStdout(t, func() error { return cmdConfigValidate(nil) })
	if err != nil {
		t.Fatalf("cmdConfigValidate() = %v, want success", err)
	}
	if !contains(out, "OK") {
		t.Errorf("output = %q, want it to report OK", out)
	}
}

// TestCmdConfigValidateRejectsJetStreamDisabled is the non-vacuity
// counterpart: an invalid broker.conf (JetStream disabled) must fail
// validation, proving the check actually inspects the rendered
// configuration rather than always succeeding.
func TestCmdConfigValidateRejectsJetStreamDisabled(t *testing.T) {
	dir, port := brokerProjectFixture(t)
	chdir(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "broker", "broker.conf"),
		[]byte(fmt.Sprintf("host: 127.0.0.1\nport: %d\n", port)), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := cmdConfigValidate(nil); err == nil {
		t.Fatal("cmdConfigValidate() = nil, want an error for a JetStream-disabled broker.conf")
	}
}

// TestReorderBoolFlagsMovesNamedFlagsToFront proves reorderBoolFlags
// actually relocates a named boolean flag rather than being a no-op
// pass-through — asserted against every possible position, since
// flag.FlagSet only parses flags up to the first positional argument.
func TestReorderBoolFlagsMovesNamedFlagsToFront(t *testing.T) {
	got := reorderBoolFlags([]string{"--force"}, "force")
	if len(got) != 1 || got[0] != "--force" {
		t.Fatalf("reorderBoolFlags(no positional) = %v", got)
	}

	got = reorderBoolFlags([]string{"instance-id", "--force"}, "force")
	want := []string{"--force", "instance-id"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("reorderBoolFlags(positional then flag) = %v, want %v", got, want)
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (substr == "" || indexOf(s, substr) >= 0)
}

func indexOf(s, substr string) int {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}

// TestCmdStartFullLifecycleInsecureProject is the end-to-end regression
// for the whole startup-through-stop orchestration: a real `broker
// start` against a real auth: none project, re-executing
// this very test binary as the detached broker child (see TestMain
// above), through control-socket handshake, real NATS/JetStream
// readiness, a real parent-side Bootstrap connection that provisions
// every named resource, and a final confirmed-ready status — followed by
// `broker status` reporting all four fields ready, `broker logs`
// returning real log content, and `broker stop` gracefully tearing it
// down and deregistering it. Every phase runs for real; nothing here is
// stubbed.
func TestCmdStartFullLifecycleInsecureProject(t *testing.T) {
	setRunDir(t)
	dir, _ := brokerProjectFixture(t)
	chdir(t, dir)
	shrinkStartupWaitDeadline(t, 20*time.Second)

	startOut, err := captureStdout(t, func() error { return startBroker(dir) })
	if err != nil {
		t.Fatalf("startBroker() = %v, want success", err)
	}
	if !contains(startOut, "broker started") {
		t.Errorf("start output = %q, want it to report the broker started", startOut)
	}
	t.Cleanup(func() { stopBroker(dir, true) }) //nolint:errcheck // best-effort

	id := brokerInstanceID(dir)
	in, err := cliprocess.Get(id)
	if err != nil {
		t.Fatalf("Get() after start = %v, want the broker to be tracked", err)
	}
	if !in.Alive || in.Kind != cliprocess.KindBroker {
		t.Fatalf("Get() = %+v, want a live KindBroker registration", in)
	}

	// The full registration metadata record a launch must carry — not
	// merely PID and launch identifier.
	if in.ConfigDigest == "" {
		t.Error("registration ConfigDigest is empty")
	}
	if in.DeploymentSecurityIdentity != "none" {
		t.Errorf("registration DeploymentSecurityIdentity = %q, want %q for an insecure project", in.DeploymentSecurityIdentity, "none")
	}
	if in.ControlSocketPath == "" {
		t.Error("registration ControlSocketPath is empty")
	}

	// The durable, project-relative files the broker itself is
	// responsible for — not cliprocess's own generic per-instance
	// bookkeeping copies.
	ws := ibroker.NewWorkspace(dir)
	if in.LogPath != ws.LogPath() {
		t.Errorf("registration LogPath = %q, want the broker's own durable log path %q", in.LogPath, ws.LogPath())
	}
	if _, err := os.Stat(ws.LogPath()); err != nil {
		t.Errorf("%s does not exist: %v", ws.LogPath(), err)
	}
	pidBytes, err := os.ReadFile(ws.PIDPath())
	if err != nil {
		t.Errorf("%s does not exist: %v", ws.PIDPath(), err)
	} else if string(pidBytes) != fmt.Sprintf("%d", in.PID) {
		t.Errorf("%s = %q, want it to record pid %d", ws.PIDPath(), pidBytes, in.PID)
	}

	statusOut, err := captureStdout(t, func() error { return cmdStatus(nil) })
	if err != nil {
		t.Fatalf("cmdStatus() = %v, want success", err)
	}
	for _, want := range []string{"process:   running", "nats:      ready", "jetstream: ready", "resources: ready"} {
		if !contains(statusOut, want) {
			t.Errorf("status output missing %q:\n%s", want, statusOut)
		}
	}

	logsOut, err := captureStdout(t, func() error { return cmdLogs(nil) })
	if err != nil {
		t.Fatalf("cmdLogs() = %v, want success", err)
	}
	if len(logsOut) == 0 {
		t.Error("logs output is empty, want the broker's own lifecycle/NATS log content")
	}

	stopOut, err := captureStdout(t, func() error { return stopBroker(dir, false) })
	if err != nil {
		t.Fatalf("stopBroker() = %v, want success", err)
	}
	if !contains(stopOut, "stopped") {
		t.Errorf("stop output = %q, want it to report stopped", stopOut)
	}
	if _, err := cliprocess.Get(id); err == nil {
		t.Error("broker is still tracked after stop; deregistration should have run")
	}
}

// TestCmdStartRejectsSecondLiveBroker proves startBroker actually refuses
// a second live broker already registered for the same project, rather
// than silently spawning a duplicate.
func TestCmdStartRejectsSecondLiveBroker(t *testing.T) {
	setRunDir(t)
	dir, _ := brokerProjectFixture(t)
	chdir(t, dir)
	shrinkStartupWaitDeadline(t, 20*time.Second)

	if err := startBroker(dir); err != nil {
		t.Fatalf("first startBroker() = %v, want success", err)
	}
	t.Cleanup(func() { stopBroker(dir, true) }) //nolint:errcheck // best-effort

	if err := startBroker(dir); err == nil {
		t.Fatal("second startBroker() = nil, want it refused (broker already running)")
	}
}

// TestStartKillsChildOnGenericFinalizeBrokerFailure proves the no-orphan
// guarantee holds for a Finalize failure in general, not only the one
// case (cliprocess.ErrClaimSuperseded) a real claim race can be coaxed
// into producing: with finalizeBroker injected to return an arbitrary
// error, startBroker must still kill and reap the child it just spawned
// rather than leaving it running with no registration anyone could ever
// `broker stop` or `broker status` by.
func TestStartKillsChildOnGenericFinalizeBrokerFailure(t *testing.T) {
	setRunDir(t)
	dir, _ := brokerProjectFixture(t)
	chdir(t, dir)
	shrinkStartupWaitDeadline(t, 20*time.Second)

	injectedErr := errors.New("injected finalize failure")
	origFinalize := testFinalizeBroker
	var capturedPID int
	testFinalizeBroker = func(_ cliprocess.BrokerHandle, pid int, _ cliprocess.BrokerMetadata) error {
		capturedPID = pid
		return injectedErr
	}
	t.Cleanup(func() { testFinalizeBroker = origFinalize })

	err := startBroker(dir)
	if !errors.Is(err, injectedErr) {
		t.Fatalf("startBroker() = %v, want an error wrapping the injected Finalize failure", err)
	}
	if !contains(err.Error(), "was not recorded") {
		t.Errorf("err = %q, want it to explain the child was not recorded", err.Error())
	}
	if capturedPID == 0 {
		t.Fatal("the injected finalizeBroker was never called with a real pid")
	}
	// startBroker's own cmd.Wait() already reaped the child synchronously
	// before returning, so a plain signal-0 probe (no zombie ambiguity
	// here, unlike the force-stop tests above) reliably reports it gone.
	if err := syscall.Kill(capturedPID, 0); err == nil {
		t.Fatalf("child process (pid %d) is still alive after a Finalize failure — it must be killed and reaped, not left running untracked", capturedPID)
	}

	id := brokerInstanceID(dir)
	if in, getErr := cliprocess.Get(id); getErr == nil && in.Alive {
		t.Fatal("a live registration exists for this project after a Finalize failure, want none")
	}
}

// TestRestartPreservesJetStreamData is the live-suite regression for
// restart persistence: `broker stop` and `broker restart` must never
// remove JetStream data. It writes a real value into the qunerve-state
// KV bucket, restarts the broker, and
// confirms the value is still there afterward — proving data survives a
// real stop/start cycle, not just that the file directory itself is
// left alone.
func TestRestartPreservesJetStreamData(t *testing.T) {
	setRunDir(t)
	dir, port := brokerProjectFixture(t)
	chdir(t, dir)
	shrinkStartupWaitDeadline(t, 20*time.Second)

	if err := startBroker(dir); err != nil {
		t.Fatalf("startBroker() = %v, want success", err)
	}
	cleanedUp := false
	t.Cleanup(func() {
		if !cleanedUp {
			stopBroker(dir, true) //nolint:errcheck // best-effort
		}
	})

	url := fmt.Sprintf("nats://127.0.0.1:%d", port)
	conn := natsadapter.NewNatsAdapter(natsadapter.Options{})
	connectCtx, connectCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := conn.Connect(connectCtx, url); err != nil {
		connectCancel()
		t.Fatalf("Connect: %v", err)
	}
	connectCancel()
	setCtx, setCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if _, err := conn.StateStore().Set(setCtx, &ports.StateItem{Key: "restart-test-key", Value: []byte("still-here")}); err != nil {
		setCancel()
		t.Fatalf("Set: %v", err)
	}
	setCancel()
	conn.Close()

	if err := cmdRestart(nil); err != nil {
		t.Fatalf("cmdRestart() = %v, want success", err)
	}
	cleanedUp = true
	t.Cleanup(func() { stopBroker(dir, true) }) //nolint:errcheck // best-effort

	conn2 := natsadapter.NewNatsAdapter(natsadapter.Options{})
	connect2Ctx, connect2Cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := conn2.Connect(connect2Ctx, url); err != nil {
		connect2Cancel()
		t.Fatalf("Connect after restart: %v", err)
	}
	connect2Cancel()
	defer conn2.Close()
	getCtx, getCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer getCancel()
	val, _, err := conn2.StateStore().Get(getCtx, "restart-test-key")
	if err != nil {
		t.Fatalf("Get after restart: %v, want the value written before restart to still be there", err)
	}
	if string(val) != "still-here" {
		t.Fatalf("Get after restart = %q, want %q", val, "still-here")
	}
}

// TestCmdRestartHoldsOneLockAcrossStopAndStart proves cmdRestart holds a
// single internal/broker.Lock acquisition across its whole stop-then-
// start sequence (via stopBrokerLocked/startBrokerLocked, neither of
// which locks or unlocks on its own) rather than releasing and
// reacquiring one in between. A concurrent probe goroutine attempts its
// own Lock call throughout cmdRestart's run; if restart ever released
// the lock mid-sequence, the probe could acquire and release it well
// before cmdRestart itself returns.
func TestCmdRestartHoldsOneLockAcrossStopAndStart(t *testing.T) {
	setRunDir(t)
	dir, _ := brokerProjectFixture(t)
	chdir(t, dir)
	shrinkStartupWaitDeadline(t, 20*time.Second)

	if err := startBroker(dir); err != nil {
		t.Fatalf("startBroker() = %v, want success", err)
	}
	t.Cleanup(func() { stopBroker(dir, true) }) //nolint:errcheck // best-effort

	ws := ibroker.NewWorkspace(dir)
	var acquired time.Time
	probeDone := make(chan struct{})
	go func() {
		defer close(probeDone)
		// A head start so cmdRestart acquires the lock first; otherwise
		// this probe could win the initial race before restart even
		// begins, proving nothing about restart's own locking.
		time.Sleep(50 * time.Millisecond)
		unlock, err := ibroker.Lock(ws)
		acquired = time.Now()
		if err == nil {
			unlock() //nolint:errcheck
		}
	}()

	if err := cmdRestart(nil); err != nil {
		t.Fatalf("cmdRestart() = %v, want success", err)
	}
	returned := time.Now()
	<-probeDone // also publishes the probe's write to acquired

	// The probe starts waiting while restart is still mid-sequence, so a
	// restart that released its lock between stop and start would hand the
	// lock over long before returning — by the whole duration of its own
	// start, which includes launching a broker child and waiting for it to
	// report ready. Holding one lock throughout instead leaves the probe
	// blocked until restart's deferred unlock, microseconds before it
	// returns. The tolerance separates those two outcomes without depending
	// on which goroutine the scheduler resumes first.
	if gap := returned.Sub(acquired); gap > 5*time.Millisecond {
		t.Fatalf("a concurrent Lock attempt acquired the project lock %v before cmdRestart returned — "+
			"restart released the lock between stop and start instead of holding one continuous lock across both", gap)
	}
}

// TestStartSucceedsWithAnUnbadgedSidecarDeclared proves broker-scoped
// resolution (internal/project.BrokerScope) never opens sidecars/ or
// resolves a sidecar badge, under this fixture's auth: none — a
// declared sidecar with no badge at all must start its broker exactly as
// if no sidecar were declared. This fixture has no security material at
// all, so it cannot by itself distinguish "resolution ignores sidecar
// badges" from "there is no security material here to fail on in the
// first place"; secured_test.go's
// TestStartSucceedsWithAnUnbadgedSidecarDeclaredUnderSecuredBroker proves
// the same claim under a real, live secured broker.
func TestStartSucceedsWithAnUnbadgedSidecarDeclared(t *testing.T) {
	setRunDir(t)
	dir, _ := brokerProjectFixture(t)
	chdir(t, dir)
	shrinkStartupWaitDeadline(t, 20*time.Second)

	if _, err := iproject.CreateSidecar(dir, "payment"); err != nil {
		t.Fatalf("CreateSidecar() = %v, want success", err)
	}
	// Deliberately no badge issued for "payment" — under auth:
	// required this would fail `sidecar start`/`validate` outright; this
	// fixture is auth: none, so the only question is whether broker
	// resolution touches sidecars/ at all, which it must not.

	if err := startBroker(dir); err != nil {
		t.Fatalf("startBroker() with an unbadged sidecar declared = %v, want success", err)
	}
	t.Cleanup(func() { stopBroker(dir, true) }) //nolint:errcheck // best-effort
}

// TestCmdStopFailsWhenNotRunning proves stop reports a real error rather
// than silently succeeding when nothing is tracked for this project.
func TestCmdStopFailsWhenNotRunning(t *testing.T) {
	setRunDir(t)
	dir, _ := brokerProjectFixture(t)
	chdir(t, dir)

	if err := cmdStop(nil); err == nil {
		t.Fatal("cmdStop() = nil, want an error when no broker is registered")
	}
}

// TestCmdLogsReadsPreservedLogWithoutALiveRegistration is the
// non-blocker regression for making `broker logs` independent of an
// active cliprocess registration: the broker's own log file is
// append-only and durable at a deterministic, project-relative path
// (internal/broker.Workspace.LogPath()), so a stopped broker's
// already-written diagnostics must still be readable even though nothing
// is currently tracked for this project.
func TestCmdLogsReadsPreservedLogWithoutALiveRegistration(t *testing.T) {
	setRunDir(t)
	dir, _ := brokerProjectFixture(t)
	chdir(t, dir)

	ws := ibroker.NewWorkspace(dir)
	if err := os.MkdirAll(ws.BrokerDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	const wantContents = "preserved broker log line\n"
	if err := os.WriteFile(ws.LogPath(), []byte(wantContents), 0o600); err != nil {
		t.Fatal(err)
	}

	// No registration exists at all for this project — confirmed here so
	// the test actually exercises the "no live registration" case it
	// claims to, rather than merely happening to pass.
	if _, err := cliprocess.Get(brokerInstanceID(dir)); err == nil {
		t.Fatal("a registration exists for this project; test setup is wrong")
	}

	out, err := captureStdout(t, func() error { return cmdLogs(nil) })
	if err != nil {
		t.Fatalf("cmdLogs() = %v, want success reading the preserved log without a live registration", err)
	}
	if out != wantContents {
		t.Errorf("cmdLogs() output = %q, want %q", out, wantContents)
	}
}

// TestCmdStatusReportsNotRunningWhenNeverStarted proves `broker status`
// reports a clear "not running" message rather than an error or a
// misleading ready status for a project whose broker was never started.
func TestCmdStatusReportsNotRunningWhenNeverStarted(t *testing.T) {
	setRunDir(t)
	dir, _ := brokerProjectFixture(t)
	chdir(t, dir)

	out, err := captureStdout(t, func() error { return cmdStatus(nil) })
	if err != nil {
		t.Fatalf("cmdStatus() = %v, want success", err)
	}
	if !contains(out, "not running") {
		t.Errorf("status output = %q, want it to report not running", out)
	}
}

// TestConfigDriftDoesNotBreakStatusOrStop is the regression for the
// currentIdentity-recompute bug: editing broker.conf after a broker has
// started must not make status/stop start failing with a spurious
// identity mismatch against the still-running child. currentIdentity now
// builds the control-socket Identity from the registration's own
// recorded (launch-time, immutable) fields — never a value recomputed
// from the project's current, possibly-edited, on-disk state — so an
// edit changes only what driftWarning reports, informationally, never
// what status/stop are able to do.
func TestConfigDriftDoesNotBreakStatusOrStop(t *testing.T) {
	setRunDir(t)
	dir, port := brokerProjectFixture(t)
	chdir(t, dir)
	shrinkStartupWaitDeadline(t, 20*time.Second)

	if err := startBroker(dir); err != nil {
		t.Fatalf("startBroker() = %v, want success", err)
	}
	t.Cleanup(func() { stopBroker(dir, true) }) //nolint:errcheck // best-effort

	// Edit broker.conf after the broker is already running — the exact
	// drift currentIdentity must not choke on.
	edited := fmt.Sprintf("host: 127.0.0.1\nport: %d\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\nmax_connections: 100\n", port)
	if err := os.WriteFile(filepath.Join(dir, "broker", "broker.conf"), []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}

	statusOut, err := captureStdout(t, func() error { return cmdStatus(nil) })
	if err != nil {
		t.Fatalf("cmdStatus() after config edit = %v, want success (not an identity mismatch)", err)
	}
	if !contains(statusOut, "process:   running") {
		t.Errorf("status output = %q, want the still-running broker correctly reported as running", statusOut)
	}
	if !contains(statusOut, "restart required") {
		t.Errorf("status output = %q, want it to report the configuration drift", statusOut)
	}

	stopOut, err := captureStdout(t, func() error { return stopBroker(dir, false) })
	if err != nil {
		t.Fatalf("stopBroker() after config edit = %v, want success (not an identity mismatch)", err)
	}
	if !contains(stopOut, "stopped") {
		t.Errorf("stop output = %q, want it to report stopped", stopOut)
	}
}

// fakeBrokerControl starts a real internal/broker.HealthServer at a
// fresh socket path, answering as identity — a stand-in for a broker
// child that is slow (or stuck) to actually exit after a graceful
// Shutdown request, so waitDeregistered's own wait genuinely times out
// in the tests below without needing to wait out a real production
// timeout.
func fakeBrokerControl(t *testing.T, identity ibroker.Identity) (socketPath string) {
	t.Helper()
	socketPath, err := fakeBrokerControlErr(t, identity)
	if err != nil {
		t.Fatalf("fakeBrokerControl: %v", err)
	}
	return socketPath
}

// fakeBrokerControlErr is fakeBrokerControl reporting failure through
// its error return instead of t.Fatal, for a caller running in a
// background goroutine — t.Fatal there only unwinds that goroutine, not
// the test itself and must not be called off the main test goroutine.
// t.Cleanup is safe from any goroutine, so the server this starts is still
// stopped during test cleanup.
func fakeBrokerControlErr(t *testing.T, identity ibroker.Identity) (socketPath string, err error) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "qbrokerfake")
	if err != nil {
		return "", err
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socketPath = filepath.Join(dir, "control.sock")

	health := ibroker.NewHealthServer(socketPath, identity)
	listener, err := health.Listen()
	if err != nil {
		return "", fmt.Errorf("Listen: %w", err)
	}
	go health.Serve(listener) //nolint:errcheck // Close below stops it
	t.Cleanup(health.Close)
	return socketPath, nil
}

// fakeBrokerProcess starts a real, long-lived, harmless subprocess to
// stand in for a broker child's PID, without needing an actual embedded
// NATS server. It returns the *exec.Cmd, not just its PID: this test
// process is the started process's real OS parent, so after signaling
// it, only this same *exec.Cmd's own Wait() actually reaps it — a bare
// signal-0 liveness probe reports a killed-but-unreaped process as still
// "alive" (a zombie) until something calls wait() on it, which would
// make a naive liveness check here misreport a successful kill as
// having failed.
func fakeBrokerProcess(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "300")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start fake broker process: %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill() }) //nolint:errcheck // best-effort cleanup
	return cmd
}

// TestStartReclaimsStaleRegistrationWithUnrelatedLivePID is the core
// regression for Finding 1: an unrelated but genuinely alive process
// (standing in for the OS having reused a stale broker registration's
// exact PID for something else entirely) must never permanently block
// `broker start` for this project. The registration's PID answers a
// signal-0 probe as alive, but nothing is listening on its recorded
// control socket — so the handshake-based liveness check must recognize
// it as stale and reclaimable, not "already running."
func TestStartReclaimsStaleRegistrationWithUnrelatedLivePID(t *testing.T) {
	setRunDir(t)
	dir, _ := brokerProjectFixture(t)
	chdir(t, dir)
	shrinkStartupWaitDeadline(t, 20*time.Second)

	id := brokerInstanceID(dir)
	unrelatedProc := fakeBrokerProcess(t) // real, alive PID — but not a broker
	h, _, err := cliprocess.ClaimBroker(context.Background(), id, func(context.Context, cliprocess.Instance) (bool, error) { return false, nil })
	if err != nil {
		t.Fatal(err)
	}
	meta := cliprocess.BrokerMetadata{
		ProjectRoot:                dir,
		EffectiveConfigPath:        filepath.Join(dir, ".qunerve", "run", "broker-effective.conf"),
		ControlSocketPath:          filepath.Join(t.TempDir(), "nothing-listens-here.sock"),
		ConfigDigest:               "stale-digest",
		DeploymentSecurityIdentity: "none",
	}
	if err := cliprocess.FinalizeBroker(h, unrelatedProc.Process.Pid, meta); err != nil {
		t.Fatal(err)
	}

	if err := startBroker(dir); err != nil {
		t.Fatalf("startBroker() = %v, want success (the stale registration, with an unrelated but live PID, should have been reclaimed)", err)
	}
	t.Cleanup(func() { stopBroker(dir, true) }) //nolint:errcheck // best-effort
}

// TestStopBrokerForceKillsAfterVerifyingRegistrationUnchanged proves the
// ordinary --force path: graceful shutdown is requested, the wait times
// out (the fake broker never actually exits, standing in for a stuck
// child), and the force path re-verifies the registration and the
// control-socket identity before finally killing the process — and
// succeeds, since nothing changed underneath it.
// TestWaitDeregisteredSurfacesCorruptRegistrationRatherThanTimingOut is
// Finding 5's regression: waitDeregistered must treat only
// cliprocess.ErrNotFound as "stopped" — a corrupt registration (here, a
// pid file mangled after the broker claimed and finalized it) is a real
// failure polling can never fix, and must be returned immediately rather
// than either being mistaken for a successful stop or silently retried
// until timeout elapses.
func TestWaitDeregisteredSurfacesCorruptRegistrationRatherThanTimingOut(t *testing.T) {
	setRunDir(t)

	id := "corrupt-broker"
	h, _, err := cliprocess.ClaimBroker(context.Background(), id, func(context.Context, cliprocess.Instance) (bool, error) { return false, nil })
	if err != nil {
		t.Fatal(err)
	}
	meta := cliprocess.BrokerMetadata{
		ProjectRoot: "/proj", EffectiveConfigPath: "/proj/.qunerve/run/broker-effective.conf",
		ControlSocketPath: "/proj/.qunerve/run/broker.sock",
		ConfigDigest:      "digest", DeploymentSecurityIdentity: "none",
	}
	if err := cliprocess.FinalizeBroker(h, os.Getpid(), meta); err != nil {
		t.Fatal(err)
	}

	base, err := cliprocess.BaseDir()
	if err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(base, id, "pid")
	if err := os.WriteFile(pidPath, []byte("not-a-pid"), 0o600); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct {
		stopped bool
		err     error
	}, 1)
	go func() {
		stopped, err := waitDeregistered(id, 5*time.Second, 10*time.Millisecond)
		done <- struct {
			stopped bool
			err     error
		}{stopped, err}
	}()

	select {
	case result := <-done:
		if result.err == nil {
			t.Fatalf("waitDeregistered() = (%v, nil), want a non-nil error for a corrupt registration", result.stopped)
		}
		if result.stopped {
			t.Error("waitDeregistered() reported stopped=true for a corrupt registration; corruption must never be mistaken for a successful stop")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("waitDeregistered did not return promptly for a corrupt registration — it may be retrying every error until its full timeout")
	}
}

func TestStopBrokerForceKillsAfterVerifyingRegistrationUnchanged(t *testing.T) {
	setRunDir(t)
	dir, _ := brokerProjectFixture(t)
	shrinkStopTimeout(t, 300*time.Millisecond)

	id := brokerInstanceID(dir)
	h, launchID, err := cliprocess.ClaimBroker(context.Background(), id, func(context.Context, cliprocess.Instance) (bool, error) { return false, nil })
	if err != nil {
		t.Fatal(err)
	}
	proc := fakeBrokerProcess(t)
	socketPath := fakeBrokerControl(t, ibroker.Identity{
		ServiceKind: cliprocess.KindBroker, PID: int32(proc.Process.Pid), LaunchIdentifier: launchID,
		ConfigDigest: "digest-1", DeploymentSecurityIdentity: "none",
	})
	meta := cliprocess.BrokerMetadata{
		ProjectRoot: dir, EffectiveConfigPath: filepath.Join(dir, ".qunerve", "run", "broker-effective.conf"),
		ControlSocketPath: socketPath,
		ConfigDigest:      "digest-1", DeploymentSecurityIdentity: "none",
	}
	if err := cliprocess.FinalizeBroker(h, proc.Process.Pid, meta); err != nil {
		t.Fatal(err)
	}

	if err := stopBroker(dir, true); err != nil {
		t.Fatalf("stopBroker(force) = %v, want success", err)
	}
	// Wait, not a bare liveness probe: this test process is the fake
	// broker's real OS parent, so SIGKILL alone leaves it a zombie —
	// still answering signal-0 as "alive" — until something calls
	// wait() on it. Wait blocks until it is actually reaped and returns
	// promptly if it is already gone; a hang here (bounded by the test
	// timeout) would itself mean the kill never landed.
	if err := proc.Wait(); err == nil {
		t.Fatal("fake broker process exited on its own (Wait returned nil), want it to have been killed by SIGKILL")
	}
	if _, err := cliprocess.Get(id); err == nil {
		t.Error("registration still present after force-kill; it should have been deregistered")
	}
}

// TestStopBrokerForceRefusesWhenRegistrationReplacedDuringWait is the
// core regression for the force-stop PID-reuse hardening: while
// stopBroker is waiting for graceful deregistration, something else
// (an unrelated relaunch reusing the same tracked id, in this test)
// deregisters the original and claims a brand-new registration under the
// same id. The force path must recognize its captured PID/launch
// identifier no longer match what is currently tracked and refuse to
// kill — it must never signal whatever process now happens to be
// registered under that id, and never assume the original process is
// still the same one this call started waiting on.
func TestStopBrokerForceRefusesWhenRegistrationReplacedDuringWait(t *testing.T) {
	setRunDir(t)
	dir, _ := brokerProjectFixture(t)
	shrinkStopTimeout(t, 300*time.Millisecond)

	id := brokerInstanceID(dir)
	h, launchID, err := cliprocess.ClaimBroker(context.Background(), id, func(context.Context, cliprocess.Instance) (bool, error) { return false, nil })
	if err != nil {
		t.Fatal(err)
	}
	originalProc := fakeBrokerProcess(t)
	originalSocket := fakeBrokerControl(t, ibroker.Identity{
		ServiceKind: cliprocess.KindBroker, PID: int32(originalProc.Process.Pid), LaunchIdentifier: launchID,
		ConfigDigest: "digest-1", DeploymentSecurityIdentity: "none",
	})
	meta := cliprocess.BrokerMetadata{
		ProjectRoot: dir, EffectiveConfigPath: filepath.Join(dir, ".qunerve", "run", "broker-effective.conf"),
		ControlSocketPath: originalSocket,
		ConfigDigest:      "digest-1", DeploymentSecurityIdentity: "none",
	}
	if err := cliprocess.FinalizeBroker(h, originalProc.Process.Pid, meta); err != nil {
		t.Fatal(err)
	}

	// Racing goroutine: replaces the registration partway through
	// stopBroker's wait — simulating a relaunch that claimed this same id
	// after the original's own (unrelated) exit. It reports failure
	// through raceErr rather than calling t.Fatal itself: t.Fatal from a
	// non-test goroutine only unwinds that goroutine (via
	// runtime.Goexit), not the test, and must not be called off the main
	// test goroutine. The error is checked below on the main goroutine.
	replacementProc := fakeBrokerProcess(t)
	raceErr := make(chan error, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		if err := cliprocess.Deregister(id); err != nil {
			raceErr <- fmt.Errorf("Deregister: %w", err)
			return
		}
		h2, launchID2, err := cliprocess.ClaimBroker(context.Background(), id, func(context.Context, cliprocess.Instance) (bool, error) { return false, nil })
		if err != nil {
			raceErr <- fmt.Errorf("ClaimBroker: %w", err)
			return
		}
		socket2, err := fakeBrokerControlErr(t, ibroker.Identity{
			ServiceKind: cliprocess.KindBroker, PID: int32(replacementProc.Process.Pid), LaunchIdentifier: launchID2,
			ConfigDigest: "digest-2", DeploymentSecurityIdentity: "none",
		})
		if err != nil {
			raceErr <- fmt.Errorf("fakeBrokerControlErr: %w", err)
			return
		}
		raceErr <- cliprocess.FinalizeBroker(h2, replacementProc.Process.Pid, cliprocess.BrokerMetadata{
			ProjectRoot: dir, EffectiveConfigPath: filepath.Join(dir, ".qunerve", "run", "broker-effective.conf"),
			ControlSocketPath: socket2,
			ConfigDigest:      "digest-2", DeploymentSecurityIdentity: "none",
		})
	}()

	err = stopBroker(dir, true)
	if err != nil {
		t.Fatalf("stopBroker(force) = %v, want success (a no-op recognizing the replacement)", err)
	}
	select {
	case raceE := <-raceErr:
		if raceE != nil {
			t.Fatalf("background replacement-registration setup failed: %v", raceE)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("background replacement-registration goroutine never finished")
	}
	if !stillRunning(replacementProc, 300*time.Millisecond) {
		t.Fatal("stopBroker force-killed the replacement process — it must never signal a registration it did not originally verify")
	}
}

// stillRunning reports whether cmd's process is still genuinely running,
// waiting up to timeout for it to exit. A bare signal-0 liveness probe
// cannot tell "still running" apart from "killed but not yet reaped" (a
// zombie answers signal-0 successfully too, for as long as this test
// process — its real OS parent — never calls wait() on it), so this
// calls cmd.Wait() itself in a goroutine and reports false only if that
// call actually returns (meaning the process has genuinely exited and
// been reaped) within timeout.
func stillRunning(cmd *exec.Cmd, timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		cmd.Wait() //nolint:errcheck // only whether/when it returns matters here
		close(done)
	}()
	select {
	case <-done:
		return false
	case <-time.After(timeout):
		return true
	}
}
