package broker

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	brokerv1 "github.com/qunerve/qunerve/api/broker/v1"
	ibroker "github.com/qunerve/qunerve/internal/broker"
	"github.com/qunerve/qunerve/internal/cliprocess"
	iproject "github.com/qunerve/qunerve/internal/project"
)

// identityDialTimeout bounds a single control-socket round trip — long
// enough to tolerate a briefly busy broker, short enough that a genuinely
// unreachable one doesn't hang a command. Mirrors
// cmd/qunerve/project's own identityDialTimeout.
const identityDialTimeout = 2 * time.Second

// currentIdentity builds the Identity a control-socket RPC against in's
// registration must present, entirely from the fields
// cliprocess.FinalizeBroker recorded at launch — never recomputed from
// the project's current on-disk state. This is deliberate: the running
// child's own control-socket identity check
// (internal/broker/health.go's checkIdentity) compares every request
// against the launch identity it was started with, which is fixed for
// the life of the process. Recomputing the configuration digest or
// deployment security identity fresh here would make status/stop/logs
// spuriously fail with an "identity mismatch" the moment an operator
// edits broker.conf while the broker is still running on the old
// configuration — exactly the config-drift bug this replaces. Detecting
// that drift and reporting it (e.g. "restart required") is a separate,
// informational concern; see driftWarning.
func currentIdentity(in cliprocess.Instance) *brokerv1.Identity {
	return &brokerv1.Identity{
		ServiceKind:                cliprocess.KindBroker,
		Pid:                        int32(in.PID),
		LaunchIdentifier:           in.LaunchIdentifier,
		ConfigDigest:               in.ConfigDigest,
		DeploymentSecurityIdentity: in.DeploymentSecurityIdentity,
	}
}

// driftWarning best-effort computes the project's current configuration
// digest and reports whether it disagrees with what this broker was
// actually launched with — informational only: it never blocks status,
// stop, or restart, and a failure computing it (e.g. the project
// directory is no longer readable) is silently ignored rather than
// surfaced as a command failure. Callers print the returned string when
// non-empty.
//
// It calls internal/broker.ComputeCurrentConfigDigest, not
// WriteEffectiveConfig+ConfigDigest: status is a read-only query with no
// reason to hold the project lock (internal/broker.Lock) or to publish
// broker-effective.conf — the file a concurrent `broker start`/`restart`
// might be mid-render of — so this never touches that file at all.
func driftWarning(in cliprocess.Instance) string {
	resolved, err := iproject.Load(in.ProjectRoot, iproject.BrokerScope(), time.Now())
	if err != nil {
		return ""
	}
	digest, err := ibroker.ComputeCurrentConfigDigest(resolved)
	if err != nil {
		return ""
	}
	if digest != in.ConfigDigest {
		return "configuration changed since this broker was started; restart required to apply it"
	}
	return ""
}

// verifyControlIdentity dials in's registered control socket and
// confirms it still answers Handshake as exactly this launch — the same
// confirmation a graceful Shutdown request already gets for free (the
// control socket's own identity check), applied explicitly wherever a
// caller is about to act on a PID without going through the control
// protocol itself (stopBroker's force-kill path).
func verifyControlIdentity(in cliprocess.Instance) error {
	conn, err := ibroker.DialControlSocket(in.ControlSocketPath)
	if err != nil {
		return err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), identityDialTimeout)
	defer cancel()
	_, err = brokerv1.NewBrokerControlClient(conn).Handshake(ctx, &brokerv1.HandshakeRequest{Identity: currentIdentity(in)})
	return err
}

// init registers this package's own control-socket handshake as
// cliprocess's BrokerLivenessVerifier: cliprocess itself has no notion
// of the broker's control protocol (it is a low-level, broker-agnostic
// package also used for untyped registrations like sidecars), so it
// exposes this as a hook rather than depending on internal/broker's
// generated gRPC types directly. Once registered, ClaimBroker's own
// reclaim decision (aliveInDir) never trusts a signal-0-alive PID alone
// for a KindBroker registration — it also requires this handshake to
// succeed, so an unrelated process that happens to hold a reused PID can
// never permanently block `broker start` for this project.
func init() {
	cliprocess.BrokerLivenessVerifier = func(in cliprocess.Instance) bool {
		return verifyControlIdentity(in) == nil
	}
}

func processStateLabel(s brokerv1.ProcessState) string {
	if s == brokerv1.ProcessState_PROCESS_STATE_RUNNING {
		return "running"
	}
	return "stopped"
}

func natsStateLabel(s brokerv1.NATSState) string {
	switch s {
	case brokerv1.NATSState_NATS_STATE_READY:
		return "ready"
	case brokerv1.NATSState_NATS_STATE_STARTING:
		return "starting"
	default:
		return "unavailable"
	}
}

func jetstreamStateLabel(s brokerv1.JetStreamState) string {
	if s == brokerv1.JetStreamState_JETSTREAM_STATE_READY {
		return "ready"
	}
	return "unavailable"
}

func resourcesStateLabel(s brokerv1.ResourcesState) string {
	switch s {
	case brokerv1.ResourcesState_RESOURCES_STATE_READY:
		return "ready"
	case brokerv1.ResourcesState_RESOURCES_STATE_FAILED:
		return "failed"
	default:
		return "pending"
	}
}

// cmdStatus implements `qunerve broker status`: it reports all four
// readiness fields (process, NATS, JetStream, resources), queried live
// over the control socket — never inferred from OS process liveness
// alone.
func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("broker status", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve broker status", fs.Arg(0))
	}

	projectDir, err := discoverProjectDir()
	if err != nil {
		return err
	}
	id := brokerInstanceID(projectDir)
	in, err := cliprocess.Get(id)
	if err != nil {
		if errors.Is(err, cliprocess.ErrNotFound) || errors.Is(err, cliprocess.ErrPendingFinalization) {
			fmt.Println("broker: not running")
			return nil
		}
		return err
	}
	// Never gate on in.Alive (a bare signal-0 probe) before even trying
	// the control socket: the probe can be wrong in both directions — an
	// unrelated process could have since reused this exact PID (Alive
	// would wrongly read true), or the probe itself could be racy or
	// permission-denied against a genuinely running broker (Alive would
	// wrongly read false while the control socket would still answer
	// correctly). The handshake is the authoritative signal; the probe
	// is not consulted at all here.
	identity := currentIdentity(in)
	conn, err := ibroker.DialControlSocket(in.ControlSocketPath)
	if err != nil {
		fmt.Println("broker: not running (stale registration)")
		return nil
	}
	defer conn.Close()
	client := brokerv1.NewBrokerControlClient(conn)

	ctx, cancel := context.WithTimeout(context.Background(), identityDialTimeout)
	defer cancel()
	resp, err := client.Status(ctx, &brokerv1.StatusRequest{Identity: identity})
	if err != nil {
		fmt.Println("broker: not running (stale registration)")
		return nil
	}

	fmt.Printf("process:   %s\n", processStateLabel(resp.Process))
	fmt.Printf("nats:      %s\n", natsStateLabel(resp.Nats))
	fmt.Printf("jetstream: %s\n", jetstreamStateLabel(resp.Jetstream))
	fmt.Printf("resources: %s\n", resourcesStateLabel(resp.Resources))
	if warning := driftWarning(in); warning != "" {
		fmt.Println(warning)
	}
	return nil
}

// logsPollInterval/logsPollBackoffMax mirror cmd/qunerve/project's own
// `sidecar logs -f` tailing cadence.
const logsPollInterval = 200 * time.Millisecond
const logsPollBackoffMax = 2 * time.Second

// cmdLogs implements `qunerve broker logs [-f]`: the broker's own durable
// log file, the same append-only stream of NATS server events and
// Qunerve lifecycle diagnostics the broker writes throughout its
// lifetime. It reads directly from
// internal/broker.Workspace.LogPath() — a deterministic, project-relative
// path — rather than requiring an active cliprocess registration: the log
// file is append-only and outlives any single launch, so a failed start
// or a stopped broker must not make its already-written diagnostics
// unreadable.
func cmdLogs(args []string) error {
	fs := flag.NewFlagSet("broker logs", flag.ContinueOnError)
	follow := fs.Bool("f", false, "follow the log as new lines are written")
	if err := fs.Parse(reorderBoolFlags(args, "f")); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve broker logs [-f]", fs.Arg(0))
	}

	projectDir, err := discoverProjectDir()
	if err != nil {
		return err
	}
	ws := ibroker.NewWorkspace(projectDir)

	f, err := os.Open(ws.LogPath())
	if err != nil {
		return fmt.Errorf("open broker log: %w", err)
	}
	defer f.Close()

	if _, err := io.Copy(os.Stdout, f); err != nil {
		return fmt.Errorf("read broker log: %w", err)
	}
	if !*follow {
		return nil
	}
	return tailFollow(f, os.Stdout)
}

// tailFollow polls f for bytes appended after the current read position,
// copying them to w as they appear. Mirrors cmd/qunerve/project's own
// tailFollow — never re-reads from the start of the file, and backs off
// its poll interval when a tick finds nothing.
func tailFollow(f *os.File, w io.Writer) error {
	interval := logsPollInterval
	for {
		n, err := io.Copy(w, f)
		if err != nil {
			return err
		}
		if n > 0 {
			interval = logsPollInterval
		} else if interval < logsPollBackoffMax {
			interval *= 2
			if interval > logsPollBackoffMax {
				interval = logsPollBackoffMax
			}
		}
		time.Sleep(interval)
	}
}

// stopPollInterval and stopTimeout bound how long `stop` waits for a
// gracefully shutting-down broker to deregister itself: the ten-second
// WaitForShutdown bound the child itself enforces, plus margin for the
// child's own process exit and deferred deregistration after that.
const stopPollInterval = 200 * time.Millisecond

// stopTimeout is a var, not a const, so tests can shrink it rather than
// waiting out the real production timeout.
var stopTimeout = ibroker.ShutdownDeadline + 20*time.Second

// cmdStop implements `qunerve broker stop [--force]`.
func cmdStop(args []string) error {
	fs := flag.NewFlagSet("broker stop", flag.ContinueOnError)
	force := fs.Bool("force", false, "escalate to SIGKILL if the broker does not stop within the timeout")
	if err := fs.Parse(reorderBoolFlags(args, "force")); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve broker stop [--force]", fs.Arg(0))
	}

	projectDir, err := discoverProjectDir()
	if err != nil {
		return err
	}
	return stopBroker(projectDir, *force)
}

// stopBroker acquires the project lock for the duration of one `broker
// stop` invocation and delegates to stopBrokerLocked. Split out so
// cmdRestart can hold a single lock across its own stop-then-start
// sequence instead of releasing and reacquiring one in between — the
// whole operation must be locked, not each half of restart separately.
func stopBroker(projectDir string, force bool) error {
	ws := ibroker.NewWorkspace(projectDir)
	unlock, err := ibroker.Lock(ws)
	if err != nil {
		return err
	}
	defer unlock() //nolint:errcheck // best-effort release
	return stopBrokerLocked(projectDir, force)
}

// stopBrokerLocked implements `broker stop`: it validates the
// control-socket handshake, requests graceful NATS
// shutdown over that same socket, and waits for the child to deregister
// itself (its own deferred cliprocess.DeregisterIfMatches, run when
// RunChild returns after a graceful Shutdown RPC) before reporting
// success. `--force` sends SIGKILL directly to the registered PID only
// after that wait times out — it never signals a merely live PID that
// stop cannot otherwise account for. Callers must already hold
// internal/broker.Lock for projectDir.
func stopBrokerLocked(projectDir string, force bool) error {
	id := brokerInstanceID(projectDir)
	in, err := cliprocess.Get(id)
	if err != nil {
		return err
	}

	// Never gate on in.Alive (a bare signal-0 probe) before even
	// attempting the handshake: the probe can be wrong in both
	// directions, and the handshake itself is the authoritative signal
	// of whether this exact launch is still reachable. See cmdStatus's
	// own comment for the same reasoning.
	identity := currentIdentity(in)
	conn, err := ibroker.DialControlSocket(in.ControlSocketPath)
	if err != nil {
		return fmt.Errorf("dial control socket: %w — the broker may still be starting, or its registration is stale (try again, or `broker stop --force`)", err)
	}
	defer conn.Close()
	client := brokerv1.NewBrokerControlClient(conn)

	hsCtx, hsCancel := context.WithTimeout(context.Background(), identityDialTimeout)
	_, err = client.Handshake(hsCtx, &brokerv1.HandshakeRequest{Identity: identity})
	hsCancel()
	if err != nil {
		return fmt.Errorf("broker is not running (control-socket handshake failed): %w", err)
	}

	shCtx, shCancel := context.WithTimeout(context.Background(), identityDialTimeout)
	_, err = client.Shutdown(shCtx, &brokerv1.ShutdownRequest{Identity: identity})
	shCancel()
	if err != nil {
		return fmt.Errorf("request shutdown: %w", err)
	}

	stopped, err := waitDeregistered(id, stopTimeout, stopPollInterval)
	if err != nil {
		return fmt.Errorf("check whether broker stopped: %w", err)
	}
	if stopped {
		fmt.Println("broker stopped")
		return nil
	}
	if !force {
		return fmt.Errorf("broker did not stop within %s (retry with --force to send SIGKILL)", stopTimeout)
	}

	// Never trust the pre-wait snapshot for the actual kill: re-fetch and
	// require the PID and launch identifier to still match what this call
	// originally verified above, and re-verify over the control socket
	// immediately before signaling — mirrors
	// cmd/qunerve/project's stopInstance force path, which exists
	// precisely because stopTimeout is long enough for the OS to have
	// reused this PID for an unrelated process, or for a relaunch to have
	// reclaimed this same tracked id, in the interim.
	reIn, err := cliprocess.Get(id)
	if err != nil {
		if !errors.Is(err, cliprocess.ErrNotFound) {
			return fmt.Errorf("re-check broker registration before force-kill: %w", err)
		}
		fmt.Println("broker already stopped")
		return nil
	}
	if reIn.PID != in.PID || reIn.LaunchIdentifier != in.LaunchIdentifier {
		fmt.Println("broker already stopped (a new instance now runs for this project)")
		return nil
	}
	if err := verifyControlIdentity(reIn); err != nil {
		return fmt.Errorf("could not verify pid %d still belongs to this broker before force-killing it: %w", reIn.PID, err)
	}

	proc, err := os.FindProcess(reIn.PID)
	if err != nil {
		return fmt.Errorf("find process %d: %w", reIn.PID, err)
	}
	if err := proc.Signal(syscall.SIGKILL); err != nil {
		return fmt.Errorf("force-kill broker (pid %d): %w", reIn.PID, err)
	}
	// DeregisterIfMatchesLaunch, not a plain Deregister: it must never
	// delete a replacement registration some other, unrelated broker
	// start claimed under the same id in the instant between the SIGKILL
	// above and this call. reIn.PID/reIn.LaunchIdentifier — not
	// reIn.ConfigPath, which every launch of this project's broker
	// shares — are exactly what was just verified and killed, so only
	// that exact registration is removed.
	if err := cliprocess.DeregisterIfMatchesLaunch(id, reIn.PID, reIn.LaunchIdentifier); err != nil {
		return fmt.Errorf("deregister broker after force-kill: %w", err)
	}
	fmt.Println("broker force-killed")
	return nil
}

// waitDeregistered polls until id is no longer tracked, up to timeout.
// Only cliprocess.ErrNotFound means "stopped" — any other error (a
// corrupt registration, a permission failure reading the run directory)
// is surfaced immediately instead of being folded into the same "still
// running, keep polling" or "gone" outcomes: neither retrying it for the
// full timeout nor silently treating it as a successful stop could ever
// be correct, since polling can never fix corruption and the registration
// was never actually confirmed removed. Mirrors cmd/qunerve/project's own
// waitDeregistered, plus this stricter error distinction.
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

// cmdRestart implements `qunerve broker restart`: an ordered stop
// followed by start against the same project, never modifying security
// material or JetStream data. A failed stop leaves the original process
// alone rather than risking a duplicate broker.
//
// It holds one internal/broker.Lock across the entire stop-then-start
// sequence, via stopBrokerLocked/startBrokerLocked rather than the
// locking stopBroker/startBroker wrappers: releasing and reacquiring the
// lock in between would let another command (a concurrent `broker
// start`, `stop`, or another `restart`) run its own full sequence in the
// gap between this restart's stop and start halves.
func cmdRestart(args []string) error {
	fs := flag.NewFlagSet("broker restart", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve broker restart", fs.Arg(0))
	}

	projectDir, err := discoverProjectDir()
	if err != nil {
		return err
	}
	ws := ibroker.NewWorkspace(projectDir)
	unlock, err := ibroker.Lock(ws)
	if err != nil {
		return err
	}
	defer unlock() //nolint:errcheck // best-effort release

	id := brokerInstanceID(projectDir)
	if in, getErr := cliprocess.Get(id); getErr == nil && in.Alive {
		if err := stopBrokerLocked(projectDir, false); err != nil {
			return fmt.Errorf("restart: %w", err)
		}
	}
	return startBrokerLocked(projectDir)
}

// reorderBoolFlags moves any argument matching one of the given boolean
// flag names to the front of args. Mirrors cmd/qunerve/project's own
// reorderBoolFlags — flag.FlagSet only parses flags up to the first
// non-flag token, so without this a boolean flag given after a
// command's own arguments would be silently misparsed.
func reorderBoolFlags(args []string, names ...string) []string {
	isFlag := func(a string) bool {
		trimmed := strings.TrimLeft(a, "-")
		for _, n := range names {
			if trimmed == n {
				return true
			}
		}
		return false
	}
	flags := make([]string, 0, len(args))
	rest := make([]string, 0, len(args))
	for _, a := range args {
		if isFlag(a) {
			flags = append(flags, a)
		} else {
			rest = append(rest, a)
		}
	}
	return append(flags, rest...)
}
