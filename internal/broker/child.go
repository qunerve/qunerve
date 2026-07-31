package broker

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	brokerv1 "github.com/qunerve/qunerve/api/broker/v1"
	"github.com/qunerve/qunerve/internal/cliprocess"
	"github.com/qunerve/qunerve/internal/project"
)

// removePIDFileIfMatches best-effort removes ws.PIDPath() only if its
// current content still names pid — never a replacement launch's PID
// file this process happens to be racing during its own exit. Any
// failure (missing file, unreadable content, a mismatched PID) is
// silently ignored: PIDPath is informational only, never consulted for
// an actual liveness or ownership decision.
func removePIDFileIfMatches(ws Workspace, pid int) {
	raw, err := os.ReadFile(ws.PIDPath())
	if err != nil {
		return
	}
	recorded, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || recorded != pid {
		return
	}
	os.Remove(ws.PIDPath()) //nolint:errcheck // best-effort
}

// ChildArgs are exactly what the parent hands the broker child — the
// absolute project root, effective-config path, control-socket path,
// launch identifier, configuration digest, and deployment security
// identity — plus RegistrationID, the cliprocess id the parent claimed
// before spawning this process, which is how to look that registration
// back up. Nothing else crosses this boundary: no binding root, bootstrap
// credential, bootstrap client keypair, badge, authority location, or
// provisioning input. This process never loads any of those and cannot,
// since it is never given them.
type ChildArgs struct {
	RegistrationID string
	ProjectRoot    string
	// EffectiveConfigPath is the absolute .qunerve/run/broker-effective.conf
	// path RunChild parses independently, via NewService.
	EffectiveConfigPath string
	// ControlSocketPath is where RunChild binds the owner-only control
	// socket (internal/broker/health.go's HealthServer).
	ControlSocketPath string
	LaunchIdentifier  string
	// ConfigDigest and DeploymentSecurityIdentity are carried for the
	// control socket's own handshake to check against; RunChild does not
	// interpret them itself.
	ConfigDigest               string
	DeploymentSecurityIdentity string
}

// StartupDeadline bounds how long RunChild waits for the embedded NATS
// server to report ReadyForConnections before giving up and exiting,
// rather than running indefinitely in a half-started state nothing
// outside this process can observe. RunChild passes it to waitReadyOrStop
// explicitly as an argument, rather than that function reading this var
// itself from inside its own polling goroutine — a test exercising a
// short deadline needs only pass its own literal value to
// waitReadyOrStop directly, never mutating this package-level var at all,
// which is what previously let a still-running goroutine from an earlier,
// already-returned call race a later test's write to it.
var StartupDeadline = 30 * time.Second

// readyPollInterval bounds each individual ReadyForConnections call
// inside waitReadyOrStop's own polling goroutine. Polling in short
// bounded steps rather than a single call for the whole deadline is what
// lets that goroutine notice cancellation promptly: an early Fatal or
// stop-signal return from waitReadyOrStop closes its cancel channel, and
// the goroutine checks it between polls instead of blocking
// uninterruptibly inside one long ReadyForConnections call that would
// otherwise keep running — and keep polling svc — for up to the full
// deadline after waitReadyOrStop itself had already returned.
const readyPollInterval = 100 * time.Millisecond

// ShutdownDeadline bounds how long RunChild waits, after calling
// Shutdown, for WaitForShutdown to report completion — the same
// ten-second bound startup rollback and `broker stop`'s own wait for
// exit share. Forceful termination past this point is the parent's job,
// not the child's — but the child itself must still not hang forever
// waiting on its own graceful stop.
const ShutdownDeadline = 10 * time.Second

// registrationPollInterval and registrationWaitDeadline bound how long
// RunChild waits for the parent to finish registering it. The parent
// cannot call cliprocess.Finalize — which is what makes a registration
// visible to cliprocess.Get at all — until it has this process's PID, and
// exec.Cmd only provides that after Start returns; this process routinely
// reaches RunChild before that happens. Package-level vars, not
// constants, so tests can shrink them rather than waiting out the real
// production deadline.
var (
	registrationPollInterval = 20 * time.Millisecond
	registrationWaitDeadline = 5 * time.Second
)

// ErrNoPendingRegistration reports that this process was not launched by
// a parent that claimed and finalized a matching cliprocess registration.
// This is the hidden entry point's one access check: the entry point
// itself is not a listed user command, and nothing else stops it from
// being invoked directly, so it must reject any invocation that does not
// carry a valid, pending broker-service registration.
var ErrNoPendingRegistration = errors.New("no pending broker registration for this process")

// verifyRegistrationMatch confirms in — an already-fetched cliprocess
// registration — names exactly this process's PID and every typed
// KindBroker field ClaimBroker/FinalizeBroker recorded for it: kind,
// project root, launch identifier, effective-config path, control-socket
// path, configuration digest, and deployment security identity — read
// directly off in rather than decoded from some packed encoding of
// ConfigPath. Every field, not merely PID/kind/project-root/launch
// identifier: a parent that raced a config edit, a control-socket path
// collision, or a deployment-security change between claiming this
// registration and finalizing it must be caught here rather than silently
// let this process start under state it never actually agreed to. Split
// out from waitForPendingRegistration so a registration that exists but
// does not match can be reported immediately: Finalize fixes a
// registration's PID and typed fields permanently, so unlike a
// not-yet-registered id, a mismatch here can never become correct by
// waiting longer.
func verifyRegistrationMatch(in cliprocess.Instance, args ChildArgs) error {
	if in.PID != os.Getpid() {
		return fmt.Errorf("%w: registered pid %d does not match this process (%d)",
			ErrNoPendingRegistration, in.PID, os.Getpid())
	}
	if in.Kind != cliprocess.KindBroker {
		return fmt.Errorf("%w: registration is not a broker registration", ErrNoPendingRegistration)
	}
	if in.ProjectRoot != args.ProjectRoot ||
		in.LaunchIdentifier != args.LaunchIdentifier ||
		in.ConfigPath != args.EffectiveConfigPath ||
		in.ControlSocketPath != args.ControlSocketPath ||
		in.ConfigDigest != args.ConfigDigest ||
		in.DeploymentSecurityIdentity != args.DeploymentSecurityIdentity {
		return fmt.Errorf("%w: registration does not match the arguments this process was started with",
			ErrNoPendingRegistration)
	}
	return nil
}

// waitForPendingRegistration polls cliprocess for args.RegistrationID
// until a matching registration appears or registrationWaitDeadline
// elapses. Only cliprocess.ErrNotFound ("nothing claimed yet") and
// cliprocess.ErrPendingFinalization ("claimed, Finalize just has not run
// yet") are retried — the same generic cliprocess.Claim/Finalize
// mechanism cmd/qunerve/project's sidecar commands already use for this
// purpose. Any other error (permission denied, a corrupt pid file or
// config) is surfaced immediately instead — retrying it for the full
// deadline would only delay reporting a problem polling can never fix.
// The typed KindBroker registration cliprocess.go now provides sits on
// top of this same generic mechanism; this check does not depend on that
// typing to already be meaningful.
func waitForPendingRegistration(args ChildArgs) error {
	deadline := time.Now().Add(registrationWaitDeadline)
	for {
		in, err := cliprocess.Get(args.RegistrationID)
		if err == nil {
			return verifyRegistrationMatch(in, args)
		}
		if !errors.Is(err, cliprocess.ErrNotFound) && !errors.Is(err, cliprocess.ErrPendingFinalization) {
			return fmt.Errorf("%w: %v", ErrNoPendingRegistration, err)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: %v", ErrNoPendingRegistration, err)
		}
		time.Sleep(registrationPollInterval)
	}
}

// errStoppedDuringStartup is waitReadyOrStop's own sentinel for "asked to
// stop before the server ever became ready" — not a failure, so RunChild
// must not report it as one, but still a case that requires the same
// graceful shutdown as every other exit path.
var errStoppedDuringStartup = errors.New("stopped during startup")

// waitReadyOrStop blocks until svc reports ReadyForConnections, its
// Fatal channel delivers a message, or sigChan receives a stop signal —
// whichever happens first — bounded by deadline. RunChild registers
// signal handling before ever calling Start and races it here so that an
// operator's stop request during a slow startup interrupts the wait
// immediately, rather than being silently queued until readiness succeeds
// or the deadline expires.
//
// deadline is an explicit argument, not a read of the package-level
// StartupDeadline var, and the polling goroutine below checks a cancel
// signal between short, bounded ReadyForConnections calls rather than
// making one blocking call for the whole deadline: together, these are
// what let this function return promptly on the Fatal or stop-signal
// branch without leaving that goroutine still running — and still
// possibly reading whatever mutable state a caller might otherwise have
// closed over — for up to the rest of the deadline afterward.
//
// Factored out of RunChild so this race is directly testable without
// going through RunChild's own blocking post-readiness wait, which —
// like cmd/qunerve/project's runSidecarDaemon — has no clean way to stop
// itself from within the same test process.
func waitReadyOrStop(svc *Service, sigChan <-chan os.Signal, deadline time.Duration) error {
	cancel := make(chan struct{})
	defer close(cancel)

	ready := make(chan bool, 1)
	go func() {
		deadlineAt := time.Now().Add(deadline)
		for {
			select {
			case <-cancel:
				return
			default:
			}
			remaining := time.Until(deadlineAt)
			if remaining <= 0 {
				ready <- false
				return
			}
			poll := readyPollInterval
			if remaining < poll {
				poll = remaining
			}
			if svc.ReadyForConnections(poll) {
				ready <- true
				return
			}
		}
	}()

	select {
	case ok := <-ready:
		if !ok {
			return fmt.Errorf("broker did not become ready for connections within %s", deadline)
		}
		return nil
	case msg := <-svc.Fatal():
		return fmt.Errorf("broker reported a fatal error during startup: %s", msg)
	case <-sigChan:
		return errStoppedDuringStartup
	}
}

// shutdownAndWait calls Shutdown and waits, bounded by ShutdownDeadline,
// for it to complete — the one graceful-stop sequence every RunChild exit
// path funnels through, including a startup failure: Start may already
// have bound the listener or begun enabling JetStream before readiness
// failed or a stop signal arrived, so a started service is always shut
// down, never merely abandoned.
func shutdownAndWait(svc *Service) error {
	svc.Shutdown()
	if !svc.WaitForShutdown(ShutdownDeadline) {
		return fmt.Errorf("broker did not shut down within %s", ShutdownDeadline)
	}
	return nil
}

// RunChild is the hidden broker-child entry point: re-executed by the
// parent, not listed as a user command, and refusing to run at all
// without a valid, pending
// broker-service registration (waitForPendingRegistration). It registers
// signal handling and the control socket (internal/broker/health.go)
// before ever starting the server, parses the effective configuration
// independently (NewService), starts the embedded server, races
// readiness against a fatal server error, an OS termination signal, and
// a control-socket shutdown request (waitReadyOrStop), reports the
// process/NATS/JetStream state it observes directly as it goes, always
// shuts a started service down gracefully before returning — on every
// exit path, not only the successful one — and removes its own
// registration on exit only if it is still the one registered
// (cliprocess.DeregisterIfMatches).
//
// The parent is responsible for actually detaching this process into its
// own session (SysProcAttr.Setsid, matching cmd/qunerve/project's
// runSidecarDetached for sidecars) before it ever reaches this function;
// RunChild itself assumes no controlling terminal and never reads stdin.
func RunChild(args ChildArgs, logOutput io.Writer) error {
	if err := waitForPendingRegistration(args); err != nil {
		return err
	}
	// DeregisterIfMatchesLaunch, not a plain Deregister: it must never
	// delete a replacement registration a later, unrelated broker start
	// claimed under the same id after this process had already exited or
	// was killed out from under it. It compares pid and launch
	// identifier, not pid and effective-config path — every launch of
	// this project's broker records the exact same effective-config
	// path, so that alone could never tell this launch apart from a
	// replacement; the launch identifier ClaimBroker minted fresh for
	// this specific claim episode distinguishes this launch from another.
	defer cliprocess.DeregisterIfMatchesLaunch( //nolint:errcheck // best-effort
		args.RegistrationID, os.Getpid(), args.LaunchIdentifier)
	// Workspace.PIDPath is best-effort and purely informational — never
	// the authoritative liveness record cliprocess's own registration is
	// — so its removal here is likewise best-effort: only if it still
	// names this exact process, never a replacement launch's PID file
	// this process's own late cleanup would otherwise race after
	// exiting. A hard kill (SIGKILL, crash) still leaves it stale; this
	// only covers RunChild's own graceful exit paths.
	stateRoot, err := project.ResolveStateRoot(args.ProjectRoot)
	if err != nil {
		return err
	}
	defer removePIDFileIfMatches(NewWorkspaceAt(args.ProjectRoot, stateRoot), os.Getpid())

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigChan)

	health := NewHealthServer(args.ControlSocketPath, Identity{
		ServiceKind:                "broker",
		PID:                        int32(os.Getpid()),
		LaunchIdentifier:           args.LaunchIdentifier,
		ConfigDigest:               args.ConfigDigest,
		DeploymentSecurityIdentity: args.DeploymentSecurityIdentity,
	})
	listener, err := health.Listen()
	if err != nil {
		return fmt.Errorf("start control socket: %w", err)
	}
	go health.Serve(listener) //nolint:errcheck // Close below stops it; nothing left to act on afterward
	defer health.Close()

	// stopChan merges the OS termination signal and a control-socket
	// Shutdown request into one channel: a graceful socket request and a
	// supported graceful termination signal are treated identically, and
	// waitReadyOrStop and the post-readiness wait below both need to
	// react to either the same way.
	stopChan := make(chan os.Signal, 1)
	go func() {
		select {
		case s := <-sigChan:
			stopChan <- s
		case <-health.ShutdownRequested():
			stopChan <- syscall.SIGTERM
		}
	}()

	// One deadline covers the whole readiness sequence — NATS/JetStream
	// readiness through resources: ready — not merely the NATS listener on
	// its own: the child enforces the bounded startup deadline as well as
	// the parent, and shuts itself down if it is not marked ready in time.
	// Computed once, up front, so the resource-bootstrap wait below gets
	// whatever budget NATS/JetStream readiness did not already spend, not
	// a second full StartupDeadline of its own.
	startDeadlineAt := time.Now().Add(StartupDeadline)

	svc, err := NewService(args.EffectiveConfigPath, args.ProjectRoot, logOutput)
	if err != nil {
		return err
	}
	// Compares against the digest nats-server itself computed while
	// constructing svc (Service.ConfigDigest), not a digest recomputed
	// from a separate, independent read of args.EffectiveConfigPath: two
	// separate reads of the same path can each observe different content
	// if a write lands between them (another writer, a racing `broker
	// restart`), which would let this check pass while NewService above
	// had already parsed something no one actually registered. Comparing
	// against what NewService's own single read produced closes that gap
	// rather than narrowing it.
	if svc.ConfigDigest() != args.ConfigDigest {
		if shutErr := shutdownAndWait(svc); shutErr != nil {
			return fmt.Errorf("%w: effective config changed between registration and startup (registered digest %s, actual %s); shutdown after refusal also failed: %v",
				ErrNoPendingRegistration, args.ConfigDigest, svc.ConfigDigest(), shutErr)
		}
		return fmt.Errorf("%w: effective config changed between registration and startup (registered digest %s, actual %s)",
			ErrNoPendingRegistration, args.ConfigDigest, svc.ConfigDigest())
	}

	health.SetProcess(brokerv1.ProcessState_PROCESS_STATE_RUNNING)
	svc.Start()

	if err := waitReadyOrStop(svc, stopChan, time.Until(startDeadlineAt)); err != nil {
		return handleStartupFailure(svc, health, err, logOutput)
	}
	health.SetNATS(brokerv1.NATSState_NATS_STATE_READY)
	if svc.JetStreamEnabled() {
		health.SetJetStream(brokerv1.JetStreamState_JETSTREAM_STATE_READY)
	} else {
		health.SetJetStream(brokerv1.JetStreamState_JETSTREAM_STATE_UNAVAILABLE)
	}

	if err := waitResourcesReadyOrStop(health, stopChan, svc.Fatal(), time.Until(startDeadlineAt)); err != nil {
		return handleStartupFailure(svc, health, err, logOutput)
	}

	select {
	case <-stopChan:
	case msg := <-svc.Fatal():
		NewLifecycleLogger(logOutput).Printf("broker reported a fatal error: %s", msg)
	}

	health.SetProcess(brokerv1.ProcessState_PROCESS_STATE_STOPPED)
	return shutdownAndWait(svc)
}

// waitResourcesReadyOrStop blocks until health's Resources field settles
// into a terminal state (ResourcesSettled: READY or FAILED), a stop
// signal arrives, Service reports a fatal error, or deadline elapses —
// whichever happens first. Without this, RunChild would otherwise wait on
// the parent's resource bootstrap indefinitely once NATS/JetStream
// readiness alone had already succeeded — the same bounded-startup-
// deadline guarantee applied to the whole readiness sequence rather than
// only its NATS half.
func waitResourcesReadyOrStop(health *HealthServer, stopChan <-chan os.Signal, fatal <-chan string, deadline time.Duration) error {
	select {
	case state := <-health.ResourcesSettled():
		if state != brokerv1.ResourcesState_RESOURCES_STATE_READY {
			return errors.New("resource bootstrap reported failure")
		}
		return nil
	case msg := <-fatal:
		return fmt.Errorf("broker reported a fatal error during startup: %s", msg)
	case <-stopChan:
		return errStoppedDuringStartup
	case <-time.After(deadline):
		return fmt.Errorf("resources did not become ready within %s", deadline)
	}
}

// handleStartupFailure runs the unconditional graceful cleanup RunChild
// performs whenever waitReadyOrStop returns: Shutdown a started service
// regardless of why waiting stopped — Start may already have bound the
// listener or begun enabling JetStream before readiness failed or a stop
// signal arrived, so it is never merely abandoned — logging, rather than
// returning, a separate shutdown failure so it never masks waitErr, and
// treating "asked to stop before ready" (errStoppedDuringStartup) as
// success rather than an error. health may be nil, for tests exercising
// this in isolation from the control socket.
func handleStartupFailure(svc *Service, health *HealthServer, waitErr error, logOutput io.Writer) error {
	if health != nil {
		health.SetProcess(brokerv1.ProcessState_PROCESS_STATE_STOPPED)
	}
	if shutdownErr := shutdownAndWait(svc); shutdownErr != nil {
		NewLifecycleLogger(logOutput).Printf("shutdown after failed startup: %v", shutdownErr)
	}
	if errors.Is(waitErr, errStoppedDuringStartup) {
		return nil
	}
	return waitErr
}
