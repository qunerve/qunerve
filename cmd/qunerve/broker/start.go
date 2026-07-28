package broker

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"

	"google.golang.org/grpc"

	brokerv1 "github.com/qunerve/qunerve/api/broker/v1"
	ibroker "github.com/qunerve/qunerve/internal/broker"
	"github.com/qunerve/qunerve/internal/cliprocess"
	iproject "github.com/qunerve/qunerve/internal/project"
)

// childFlagName marks the re-exec'd broker child process: a hidden
// internal broker-child entry point, not listed as a user command — a
// flag on `broker start`, undocumented and never meant to be set by
// hand, mirroring cmd/qunerve/project's own --internal-child flag on
// `sidecar start`. The remaining internal-* flags below carry exactly
// the five inputs the parent hands the child — nothing else crosses
// this boundary.
const childFlagName = "internal-child"

// execPath resolves the binary startBroker re-execs. A var, not a direct
// os.Executable() call, so tests can point it at a real subprocess
// without the go test binary itself needing to behave like qunerve.
// Mirrors cmd/qunerve/project's own execPath.
var execPath = os.Executable

// finalizeBroker calls cliprocess.FinalizeBroker. A var, not a direct
// call, so a test can inject an arbitrary Finalize failure — not only
// the one case (ErrClaimSuperseded) a real claim race can be coaxed
// into producing — to prove startBrokerLocked's no-orphan guarantee
// (kill and reap the just-spawned child on any Finalize failure) holds
// in general, without needing a genuine filesystem race to exercise it.
var finalizeBroker = cliprocess.FinalizeBroker

// startupWaitDeadline bounds how long the parent waits, after spawning
// the child, for the full readiness sequence (control-socket handshake
// through resources: ready) — longer
// than internal/broker.StartupDeadline (the child's own bound on
// NATS/JetStream readiness alone) so the parent does not give up before
// the child has had a chance to self-report a genuine failure through
// that same deadline. A package var, not a constant, so tests can shrink
// it rather than waiting out the real production deadline.
var startupWaitDeadline = ibroker.StartupDeadline + 15*time.Second

// controlPollInterval bounds each retry of the parent's own
// control-socket dial-and-handshake loop while waiting for the child's
// listener to come up.
const controlPollInterval = 50 * time.Millisecond

// cmdStart implements `qunerve broker start` and, via the hidden
// childFlagName branch, the broker child entry point.
func cmdStart(args []string) error {
	fs := flag.NewFlagSet("broker start", flag.ContinueOnError)
	child := fs.Bool(childFlagName, false, "internal: do not set directly")
	launchIdentifier := fs.String("launch-identifier", "", "internal: do not set directly")
	configDigest := fs.String("config-digest", "", "internal: do not set directly")
	deploymentSecurityIdentity := fs.String("deployment-security-identity", "", "internal: do not set directly")
	controlSocket := fs.String("control-socket", "", "internal: do not set directly")
	effectiveConfig := fs.String("effective-config", "", "internal: do not set directly")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve broker start", fs.Arg(0))
	}

	projectDir, err := discoverProjectDir()
	if err != nil {
		return err
	}

	if *child {
		return runChildEntry(childEntryArgs{
			projectDir:                 projectDir,
			effectiveConfigPath:        *effectiveConfig,
			controlSocketPath:          *controlSocket,
			launchIdentifier:           *launchIdentifier,
			configDigest:               *configDigest,
			deploymentSecurityIdentity: *deploymentSecurityIdentity,
		})
	}
	return startBroker(projectDir)
}

// childEntryArgs are the CLI-flag form of internal/broker.ChildArgs — the
// hidden entry point's own inputs, packed onto the re-exec'd command line
// by startBroker.
type childEntryArgs struct {
	projectDir                 string
	effectiveConfigPath        string
	controlSocketPath          string
	launchIdentifier           string
	configDigest               string
	deploymentSecurityIdentity string
}

// runChildEntry looks up this process's own RegistrationID (deterministic
// from projectDir, exactly as startBroker computed it before spawning),
// builds ChildArgs, and calls internal/broker.RunChild. Standard
// output/error already point at the broker's own log file — startBroker
// set cmd.Stdout/cmd.Stderr to it before this process was ever exec'd —
// so RunChild's lifecycle diagnostics are written there simply by using
// os.Stdout, without reopening anything.
func runChildEntry(a childEntryArgs) error {
	return ibroker.RunChild(ibroker.ChildArgs{
		RegistrationID:             brokerInstanceID(a.projectDir),
		ProjectRoot:                a.projectDir,
		EffectiveConfigPath:        a.effectiveConfigPath,
		ControlSocketPath:          a.controlSocketPath,
		LaunchIdentifier:           a.launchIdentifier,
		ConfigDigest:               a.configDigest,
		DeploymentSecurityIdentity: a.deploymentSecurityIdentity,
	}, os.Stdout)
}

// startBroker implements `broker start`'s full startup sequence: it
// resolves and renders the project's broker configuration, claims a
// typed broker registration (which itself refuses a second live broker
// for the same project), spawns the detached broker child, waits for its
// control-socket handshake and NATS/JetStream readiness, makes the real
// parent-side bootstrap connection and idempotently provisions every
// required resource (internal/broker.Bootstrap), reports resources: ready
// over the control socket, and confirms a fully-ready status response
// before releasing the child process handle.
func startBroker(projectDir string) error {
	ws := ibroker.NewWorkspace(projectDir)
	unlock, err := ibroker.Lock(ws)
	if err != nil {
		return err
	}
	defer unlock() //nolint:errcheck // best-effort release
	return startBrokerLocked(projectDir)
}

// startBrokerLocked is startBroker's implementation, callable directly
// by cmdRestart (process.go) once it already holds internal/broker.Lock
// for projectDir itself — so a restart's stop-then-start sequence runs
// under one lock acquisition, never releasing and reacquiring one in
// between. Callers must already hold the lock.
func startBrokerLocked(projectDir string) error {
	ws := ibroker.NewWorkspace(projectDir)
	resolved, err := iproject.Load(projectDir, iproject.BrokerScope(), time.Now())
	if err != nil {
		return err
	}
	snap := resolved.BrokerRenderSnapshot()
	if snap.Insecure {
		fmt.Println("WARNING: security: none — this broker will run unsecured (anonymous, plaintext NATS)")
	}

	if err := ibroker.WriteEffectiveConfig(resolved); err != nil {
		return err
	}
	if err := ibroker.ValidateDevelopmentPosture(resolved); err != nil {
		return err
	}
	if err := ibroker.CheckDeploymentSecurityIdentity(ws, snap); err != nil {
		return err
	}
	digest, err := ibroker.ConfigDigest(ws)
	if err != nil {
		return err
	}
	secID, err := ibroker.DeploymentSecurityIdentity(snap)
	if err != nil {
		return err
	}

	id := brokerInstanceID(projectDir)
	handle, launchID, err := cliprocess.ClaimBroker(id)
	if err != nil {
		return err
	}

	// The broker's own durable, project-relative log
	// (.qunerve/broker/broker.log) — not cliprocess's own generic
	// per-instance log file — is append-only for the lifetime of the
	// registered broker instance.
	if err := os.MkdirAll(ws.BrokerDir(), 0o700); err != nil {
		cliprocess.Abandon(handle.Handle) //nolint:errcheck // rolling back a failed start
		return fmt.Errorf("create %s: %w", ws.BrokerDir(), err)
	}
	logFile, err := os.OpenFile(ws.LogPath(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		cliprocess.Abandon(handle.Handle) //nolint:errcheck // rolling back a failed start
		return fmt.Errorf("open broker log file: %w", err)
	}
	defer logFile.Close()

	exe, err := execPath()
	if err != nil {
		cliprocess.Abandon(handle.Handle) //nolint:errcheck // rolling back a failed start
		return fmt.Errorf("resolve qunerve executable: %w", err)
	}

	cmd := exec.Command(exe, "broker", "start",
		"--"+childFlagName,
		"--launch-identifier", launchID,
		"--config-digest", digest,
		"--deployment-security-identity", secID,
		"--control-socket", ws.ControlSocketPath(),
		"--effective-config", ws.EffectiveConfigPath(),
	)
	cmd.Dir = projectDir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	// Setsid detaches the child from this process's controlling terminal,
	// so it keeps running after this process exits — starting the child
	// in its own detached session.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := cmd.Start(); err != nil {
		cliprocess.Abandon(handle.Handle) //nolint:errcheck // rolling back a failed start
		return fmt.Errorf("start broker child: %w", err)
	}
	pid := cmd.Process.Pid

	// broker.pid is a purely informational, best-effort record for an
	// operator inspecting the filesystem directly — never the
	// authoritative tracked-instance record, which is always the
	// cliprocess registration below regardless of whether this write
	// succeeds. RunChild removes it on graceful exit; see
	// Workspace.PIDPath's own doc comment for its full semantics.
	if err := os.WriteFile(ws.PIDPath(), []byte(fmt.Sprintf("%d", pid)), 0o600); err != nil {
		fmt.Fprintf(logFile, "warning: failed to write %s: %v\n", ws.PIDPath(), err)
	}

	meta := cliprocess.BrokerMetadata{
		ProjectRoot:                projectDir,
		EffectiveConfigPath:        ws.EffectiveConfigPath(),
		ControlSocketPath:          ws.ControlSocketPath(),
		ConfigDigest:               digest,
		DeploymentSecurityIdentity: secID,
		LogPath:                    ws.LogPath(),
	}
	if err := finalizeBroker(handle, pid, meta); err != nil {
		// On any Finalize failure — not just ErrClaimSuperseded — the
		// child we just spawned can never be recorded, and must not be
		// left running untracked: nothing could ever `broker stop` or
		// `broker status` it, since neither knows it exists. Kill and
		// reap it regardless of why Finalize failed.
		killErr := cmd.Process.Kill()
		cmd.Wait() //nolint:errcheck // reaping only; exit status doesn't matter here
		if errors.Is(err, cliprocess.ErrClaimSuperseded) {
			if killErr != nil {
				return fmt.Errorf("broker child (pid %d) lost a start race and could not be killed: %w", pid, killErr)
			}
			return fmt.Errorf("%w: another start already claimed this project's broker first; the process this attempt started was terminated", err)
		}
		if killErr != nil {
			return fmt.Errorf("broker child (pid %d) started but was not recorded (%v), and could not be killed: %w", pid, err, killErr)
		}
		return fmt.Errorf("broker child started (pid %d) but was not recorded, and was terminated: %w", pid, err)
	}

	identity := &brokerv1.Identity{
		ServiceKind:                cliprocess.KindBroker,
		Pid:                        int32(pid),
		LaunchIdentifier:           launchID,
		ConfigDigest:               digest,
		DeploymentSecurityIdentity: secID,
	}
	deadline := time.Now().Add(startupWaitDeadline)

	conn, client, err := waitForHandshake(ws.ControlSocketPath(), identity, deadline)
	if err != nil {
		rollbackChild(id, cmd, nil, identity) //nolint:errcheck // best-effort; the real error below is what matters
		return fmt.Errorf("broker did not become reachable: %w", err)
	}
	defer conn.Close()

	if err := waitForNATSAndJetStreamReady(client, identity, deadline); err != nil {
		rollbackChild(id, cmd, client, identity) //nolint:errcheck // best-effort
		return fmt.Errorf("broker did not become ready: %w", err)
	}

	// The remaining startup budget, not context.Background(): Bootstrap's
	// own connect/AccountInfo/provisioning sequence must still respect the
	// same overall startup deadline as every other phase, rather than
	// being allowed to hang indefinitely past it.
	bootstrapCtx, bootstrapCancel := context.WithDeadline(context.Background(), deadline)
	err = ibroker.Bootstrap(bootstrapCtx, snap)
	bootstrapCancel()
	if err != nil {
		reportResourcesFailed(client, identity)
		rollbackChild(id, cmd, client, identity) //nolint:errcheck // best-effort
		return fmt.Errorf("bootstrap: %w", err)
	}

	setCtx, setCancel := context.WithTimeout(context.Background(), identityDialTimeout)
	_, err = client.SetResourcesState(setCtx, &brokerv1.SetResourcesStateRequest{
		Identity: identity, Resources: brokerv1.ResourcesState_RESOURCES_STATE_READY,
	})
	setCancel()
	if err != nil {
		rollbackChild(id, cmd, client, identity) //nolint:errcheck // best-effort
		return fmt.Errorf("report resources ready: %w", err)
	}

	statusCtx, statusCancel := context.WithTimeout(context.Background(), identityDialTimeout)
	resp, err := client.Status(statusCtx, &brokerv1.StatusRequest{Identity: identity})
	statusCancel()
	if err != nil {
		rollbackChild(id, cmd, client, identity) //nolint:errcheck // best-effort
		return fmt.Errorf("confirm final status: %w", err)
	}
	if resp.Process != brokerv1.ProcessState_PROCESS_STATE_RUNNING ||
		resp.Nats != brokerv1.NATSState_NATS_STATE_READY ||
		resp.Jetstream != brokerv1.JetStreamState_JETSTREAM_STATE_READY ||
		resp.Resources != brokerv1.ResourcesState_RESOURCES_STATE_READY {
		rollbackChild(id, cmd, client, identity) //nolint:errcheck // best-effort
		return fmt.Errorf("broker did not confirm full readiness: %+v", resp)
	}

	if err := cmd.Process.Release(); err != nil {
		return fmt.Errorf("release broker child process: %w", err)
	}
	fmt.Printf("broker started (pid %d)\n", pid)
	return nil
}

// reportResourcesFailed best-effort informs the child that resource
// bootstrap failed, so its own Status reflects resources: failed for
// anyone observing it during the rollback rather than leaving it stuck at
// pending. Its own failure is not itself an error worth surfacing —
// rollbackChild's shutdown request/SIGTERM below is what actually stops
// the child either way.
func reportResourcesFailed(client brokerv1.BrokerControlClient, identity *brokerv1.Identity) {
	ctx, cancel := context.WithTimeout(context.Background(), identityDialTimeout)
	defer cancel()
	client.SetResourcesState(ctx, &brokerv1.SetResourcesStateRequest{ //nolint:errcheck // best-effort
		Identity: identity, Resources: brokerv1.ResourcesState_RESOURCES_STATE_FAILED,
	})
}

// waitForHandshake dials socketPath and calls Handshake with identity,
// retrying until the socket exists and answers or deadline passes. The
// child's control socket may not be bound yet the instant the parent's
// exec.Cmd.Start returns, so a bounded retry loop — not a single dial —
// is what actually observes it coming up.
func waitForHandshake(socketPath string, identity *brokerv1.Identity, deadline time.Time) (*grpc.ClientConn, brokerv1.BrokerControlClient, error) {
	for {
		if _, statErr := os.Stat(socketPath); statErr == nil {
			conn, dialErr := ibroker.DialControlSocket(socketPath)
			if dialErr == nil {
				client := brokerv1.NewBrokerControlClient(conn)
				ctx, cancel := context.WithTimeout(context.Background(), identityDialTimeout)
				_, hsErr := client.Handshake(ctx, &brokerv1.HandshakeRequest{Identity: identity})
				cancel()
				if hsErr == nil {
					return conn, client, nil
				}
				conn.Close()
			}
		}
		if time.Now().After(deadline) {
			return nil, nil, fmt.Errorf("control-socket handshake did not succeed before the startup deadline")
		}
		time.Sleep(controlPollInterval)
	}
}

// waitForNATSAndJetStreamReady polls Status until both fields report
// ready, or a terminal process/resources failure or deadline is observed
// first: the child reports NATS listener readiness once
// ReadyForConnections succeeds, then confirms embedded JetStream is
// enabled.
func waitForNATSAndJetStreamReady(client brokerv1.BrokerControlClient, identity *brokerv1.Identity, deadline time.Time) error {
	for {
		ctx, cancel := context.WithTimeout(context.Background(), identityDialTimeout)
		resp, err := client.Status(ctx, &brokerv1.StatusRequest{Identity: identity})
		cancel()
		if err == nil {
			if resp.Process == brokerv1.ProcessState_PROCESS_STATE_STOPPED {
				return errors.New("broker child stopped before becoming ready")
			}
			if resp.Nats == brokerv1.NATSState_NATS_STATE_READY && resp.Jetstream == brokerv1.JetStreamState_JETSTREAM_STATE_READY {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return errors.New("NATS/JetStream did not become ready before the startup deadline")
		}
		time.Sleep(controlPollInterval)
	}
}

// rollbackChild is startup rollback: request graceful shutdown — over
// the control socket if client is reachable,
// otherwise a plain SIGTERM — and wait for the child to exit and
// deregister itself (its own deferred cliprocess.DeregisterIfMatches).
// If it has not exited within internal/broker.ShutdownDeadline, escalate
// to SIGKILL and deregister on its behalf, since a killed child never
// reaches its own deferred cleanup.
func rollbackChild(id string, cmd *exec.Cmd, client brokerv1.BrokerControlClient, identity *brokerv1.Identity) error {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	if client != nil {
		ctx, cancel := context.WithTimeout(context.Background(), identityDialTimeout)
		client.Shutdown(ctx, &brokerv1.ShutdownRequest{Identity: identity}) //nolint:errcheck // best-effort
		cancel()
	} else if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		// The process may already be gone (e.g. it crashed on its own
		// before the handshake ever succeeded) — not itself a rollback
		// failure; the Wait below still reports whether it is gone.
		_ = err
	}

	select {
	case <-done:
		return nil // child exited and deregistered itself
	case <-time.After(ibroker.ShutdownDeadline):
	}

	cmd.Process.Kill() //nolint:errcheck // best-effort
	<-done
	// DeregisterIfMatchesLaunch, not a plain Deregister: nothing here has
	// re-verified that id still names this exact launch rather than some
	// replacement that claimed it in the meantime — matching stopBroker's
	// own force-kill path, which makes the same distinction for the same
	// reason. identity.Pid/identity.LaunchIdentifier, not a config path:
	// every launch of this project's broker records the same
	// effective-config path, so that alone could never distinguish this
	// launch from a replacement.
	return cliprocess.DeregisterIfMatchesLaunch(id, int(identity.Pid), identity.LaunchIdentifier)
}
