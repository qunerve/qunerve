package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/qunerve/qunerve/internal/adapter/grpcadapter"
	"github.com/qunerve/qunerve/internal/adapter/ipc"
	"github.com/qunerve/qunerve/internal/compose/runtime"
	"github.com/qunerve/qunerve/internal/infra/cliprocess"
	"github.com/qunerve/qunerve/internal/infra/tracing"
	iproject "github.com/qunerve/qunerve/internal/project"
)

// childFlagName marks the re-exec'd background process started by
// --detach. Not meant to be set by hand: runSidecarDetached itself sets
// it on the command line it re-execs.
const childFlagName = "internal-child"

// instanceTokenFlagName carries the launch identity runSidecarDetached
// generates for a --detach'd child across the re-exec, so the child's own
// runtime reports back the exact value cliprocess recorded for it —
// letting stop/restart verify a live PID still belongs to the instance
// they started, not a process the OS has since reused that PID for. Not
// meant to be set by hand, like childFlagName.
const instanceTokenFlagName = "instance-token"

// execPath resolves the binary runSidecarDetached re-execs. A var, not a
// direct os.Executable() call, so tests can point it at a real subprocess
// without needing the go test binary itself to behave like qunerve.
var execPath = os.Executable

// afterSpawnHook, when set, runs immediately after runSidecarDetached's
// background process has been started (passed its pid) and before
// Finalize is called. Nil in production. It exists only so a test can
// deterministically reproduce the narrow window between Claim and
// Finalize in which a competing Claim can reclaim the same id first —
// see TestRunSidecarDetachedKillsLosingChildOnClaimRace — since that
// window is otherwise too small to hit reliably by racing real
// goroutines against it.
var afterSpawnHook func(pid int)

// cmdSidecarStart implements `qunerve sidecar start <name> [--detach]`: it
// resolves only the named sidecar through SidecarScope(name), so an unrelated
// sidecar's missing badge never blocks this one. It then builds the runtime
// configuration and either runs in the foreground or detaches into the
// background.
func cmdSidecarStart(args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: qunerve sidecar start <name> [--detach]")
	}
	name := args[0]

	fs := flag.NewFlagSet("sidecar start", flag.ContinueOnError)
	var detach bool
	fs.BoolVar(&detach, "detach", false, "run in the background and return immediately")
	fs.BoolVar(&detach, "d", false, "shorthand for --detach")
	instanceName := fs.String("name", "", "instance id for --detach (defaults to the sidecar name)")
	child := fs.Bool(childFlagName, false, "internal: do not set directly")
	token := fs.String(instanceTokenFlagName, "", "internal: do not set directly")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve sidecar start <name> [--detach]", fs.Arg(0))
	}

	projectDir, err := iproject.DiscoverDir("sidecar")
	if err != nil {
		return err
	}

	if detach && !*child {
		return runSidecarDetached(projectDir, name, *instanceName)
	}

	resolved, err := iproject.Load(projectDir, iproject.SidecarScope(name), time.Now())
	if err != nil {
		return err
	}
	sidecarCfg, err := iproject.LoadSidecarConfig(projectDir, name)
	if err != nil {
		return err
	}
	rc, err := iproject.BuildRuntimeConfig(resolved, sidecarCfg, time.Now())
	if err != nil {
		return err
	}

	instanceID := *token
	if instanceID == "" {
		instanceID = newBootID()
	}
	if *child {
		id := instanceIDFor(name, *instanceName)
		defer cliprocess.Deregister(id) //nolint:errcheck // best-effort; a crash leaves state for Claim to reclaim next run
	}
	return runSidecarDaemon(rc, instanceID)
}

// instanceIDFor is the tracked instance id for a sidecar: the sidecar's
// own name, unless an explicit --name asks for something else (running
// more than one instance of the same declared sidecar).
func instanceIDFor(sidecarName, nameOverride string) string {
	if nameOverride != "" {
		return nameOverride
	}
	return sidecarName
}

// runSidecarDetached implements `sidecar start --detach`: it resolves and
// validates in the foreground (so a bad declaration or badge fails fast
// rather than spawning a background process that would immediately exit),
// then re-execs this same binary as a session-detached child with the
// project directory as its working directory, redirects its stdout/stderr
// to the instance's log file, and records the child's PID.
func runSidecarDetached(projectDir, sidecarName, instanceName string) error {
	resolved, err := iproject.Load(projectDir, iproject.SidecarScope(sidecarName), time.Now())
	if err != nil {
		return err
	}
	sidecarCfg, err := iproject.LoadSidecarConfig(projectDir, sidecarName)
	if err != nil {
		return err
	}
	if _, err := iproject.BuildRuntimeConfig(resolved, sidecarCfg, time.Now()); err != nil {
		return err
	}

	id := instanceIDFor(sidecarName, instanceName)
	handle, err := cliprocess.Claim(context.Background(), id)
	if err != nil {
		return err
	}

	logFile, err := os.OpenFile(handle.LogFilePath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		cliprocess.Abandon(handle) //nolint:errcheck // rolling back a failed start
		return fmt.Errorf("open log file: %w", err)
	}
	defer logFile.Close()

	exe, err := execPath()
	if err != nil {
		cliprocess.Abandon(handle) //nolint:errcheck // rolling back a failed start
		return fmt.Errorf("resolve qunerve executable: %w", err)
	}

	// token is minted here, in the parent, and handed to the child rather
	// than let the child mint its own: Finalize below records it as part
	// of this instance's tracked pointer before the child's own runtime
	// even starts, so the two can never disagree about what the child is
	// supposed to report back over its Status RPC.
	token := newBootID()
	cmd := exec.Command(exe, "sidecar", "start", sidecarName, "--name", id, "--"+childFlagName, "--"+instanceTokenFlagName, token)
	cmd.Dir = projectDir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	// Setsid detaches the child from this process's controlling terminal,
	// so it keeps running after this process exits.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := cmd.Start(); err != nil {
		cliprocess.Abandon(handle) //nolint:errcheck // rolling back a failed start
		return fmt.Errorf("start background instance: %w", err)
	}
	// Process.Release zeroes cmd.Process.Pid below, so capture it now for
	// both Finalize and the confirmation message.
	pid := cmd.Process.Pid

	if afterSpawnHook != nil {
		afterSpawnHook(pid)
	}

	if err := cliprocess.Finalize(handle, pid, encodeInstancePointer(projectDir, sidecarName, token)); err != nil {
		if errors.Is(err, cliprocess.ErrClaimSuperseded) {
			// Another start already reclaimed id before this Finalize ran:
			// something else now owns that tracked slot, so the child we
			// just spawned can never be recorded under it and must not be
			// left running untracked — nothing could ever `sidecar stop`
			// it. Kill and reap it rather than orphaning a duplicate.
			if killErr := cmd.Process.Kill(); killErr != nil {
				return fmt.Errorf("instance (pid %d) lost a start race and could not be killed: %w", pid, killErr)
			}
			cmd.Wait() //nolint:errcheck // reaping only; its exit status doesn't matter here
			return fmt.Errorf("%w: another start already claimed %q first; the process this attempt started was terminated", err, id)
		}
		// The child is already running; do not kill it over a bookkeeping
		// failure, but make sure the operator knows ps/stop won't see it.
		return fmt.Errorf("instance started (pid %d) but was not recorded: %w", pid, err)
	}
	if err := cmd.Process.Release(); err != nil {
		return fmt.Errorf("release background process: %w", err)
	}

	fmt.Printf("%s started (pid %d)\n", id, pid)
	return nil
}

// runSidecarDaemon assembles the sidecar: the composed core
// (internal/compose) → gRPC adapter → UDS listener. Mirrors the retired
// top-level `qunerve run`'s daemon assembly, driven by a resolved
// RuntimeConfig instead of the legacy internal/config.Config. instanceID
// identifies this process's incarnation — a --detach'd child is given the
// exact token its parent already recorded against this instance's tracked
// pointer (see instanceTokenFlagName); a foreground invocation, never
// tracked, gets a fresh one from the caller.
func runSidecarDaemon(rc *iproject.RuntimeConfig, instanceID string) error {
	rt, err := runtime.New(context.Background(), rc, tracing.Identity{NodeID: rc.NodeID, InstanceID: instanceID})
	if err != nil {
		return fmt.Errorf("assemble runtime: %w", err)
	}
	defer rt.Close() //nolint:errcheck // shutdown path

	srv := ipc.NewSidecarServer(rc.IPCSocketPath, grpcadapter.NewGrpcAdapter(rt.Engine, rt.Tracing, rt, rt.InstanceID))

	// Handle graceful termination via system signals. Shutdown order:
	// withdraw from peers and drain forwarded invocations first — they
	// still need the local app reachable — then stop the app-facing UDS
	// server; rt.Close releases the rest.
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		log.Println("Shutting down gRPC sidecar runtime gracefully...")
		if err := rt.Drain(); err != nil {
			log.Printf("peering drain: %v", err)
		}
		srv.Stop()
	}()

	log.Printf("qunerve sidecar %s starting (broker %s)", rc.NodeID, rc.BrokerURL)
	return srv.Start()
}

// newBootID returns a random UUIDv4 identifying this process's incarnation,
// so a restarted sidecar's status/audit events are distinguishable from
// the process it replaced.
func newBootID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand unavailable: %v", err)) // effectively impossible
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // Set the UUID variant bits.
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
