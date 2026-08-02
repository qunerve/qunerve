package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	brokerv1 "github.com/qunerve/qunerve/api/broker/v1"
	"github.com/qunerve/qunerve/internal/broker/lifecycle"
	"github.com/qunerve/qunerve/internal/infra/cliprocess"
	iproject "github.com/qunerve/qunerve/internal/project"
)

// BrokerInstanceID returns the deterministic claim ID for a project.
func BrokerInstanceID(projectDir string) string {
	h := sha256.Sum256([]byte(projectDir))
	return "broker-" + hex.EncodeToString(h[:])[:16]
}

// EnvAdapter implements lifecycle.Environment.
var _ lifecycle.Environment = EnvAdapter{}

type EnvAdapter struct{}

func (EnvAdapter) Lock(ctx context.Context, projectDir string) (func(), error) {
	stateRoot, err := iproject.ResolveStateRoot(projectDir)
	if err != nil {
		return nil, err
	}
	ws := NewWorkspaceAt(projectDir, stateRoot)
	unlock, err := Lock(ws)
	if err != nil {
		return nil, err
	}
	return func() { unlock() }, nil
}

func (EnvAdapter) InstanceID(ctx context.Context, projectDir string) string {
	return BrokerInstanceID(projectDir)
}

func (EnvAdapter) ResolveLaunch(ctx context.Context, projectDir string) (lifecycle.LaunchPlan, error) {
	resolved, err := iproject.Load(projectDir, iproject.BrokerScope(), time.Now())
	if err != nil {
		return lifecycle.LaunchPlan{}, err
	}
	snap := resolved.BrokerRenderSnapshot()
	ws := NewWorkspaceAt(snap.ProjectDir, snap.StateRoot)

	if err := WriteEffectiveConfig(resolved); err != nil {
		return lifecycle.LaunchPlan{}, err
	}
	if err := ValidateDevelopmentPosture(resolved); err != nil {
		return lifecycle.LaunchPlan{}, err
	}
	if err := CheckDeploymentSecurityIdentity(ws, snap); err != nil {
		return lifecycle.LaunchPlan{}, err
	}
	digest, err := ConfigDigest(ws)
	if err != nil {
		return lifecycle.LaunchPlan{}, err
	}
	secID, err := DeploymentSecurityIdentity(snap)
	if err != nil {
		return lifecycle.LaunchPlan{}, err
	}

	return lifecycle.LaunchPlan{
		ProjectDir:                 projectDir,
		InstanceID:                 BrokerInstanceID(projectDir),
		EffectiveConfigPath:        ws.EffectiveConfigPath(),
		ControlSocketPath:          ws.ControlSocketPath(),
		LogPath:                    ws.LogPath(),
		PIDPath:                    ws.PIDPath(),
		ClientURL:                  snap.ClientURL,
		ConfigDigest:               digest,
		DeploymentSecurityIdentity: secID,
		Unsecured:                  snap.Insecure,
		Provisioning:               lifecycle.ProvisioningPlan{Snapshot: provisionSnapshot{snap}},
	}, nil
}

type provisionSnapshot struct {
	iproject.BrokerRenderSnapshot
}

func (provisionSnapshot) IsProvisioningSnapshot() {}

func (EnvAdapter) ComputeDrift(ctx context.Context, projectDir string) (string, error) {
	resolved, err := iproject.Load(projectDir, iproject.BrokerScope(), time.Now())
	if err != nil {
		return "", err
	}
	return ComputeCurrentConfigDigest(resolved)
}

func (EnvAdapter) LogPath(ctx context.Context, projectDir string) (string, error) {
	stateRoot, err := iproject.ResolveStateRoot(projectDir)
	if err != nil {
		return "", err
	}
	ws := NewWorkspaceAt(projectDir, stateRoot)
	return ws.LogPath(), nil
}

func (EnvAdapter) ShowConfig(ctx context.Context, projectDir string) ([]byte, error) {
	resolved, err := iproject.Load(projectDir, iproject.BrokerScope(), time.Now())
	if err != nil {
		return nil, err
	}
	return RenderEffectiveConfig(resolved)
}

// SupervisorAdapter implements lifecycle.Supervisor.
var _ lifecycle.Supervisor = SupervisorAdapter{}

type SupervisorAdapter struct {
	ExecPath       func() (string, error)
	FinalizeBroker func(h cliprocess.BrokerHandle, pid int, meta cliprocess.BrokerMetadata) error
}

type claimRecord struct {
	plan     lifecycle.LaunchPlan
	h        cliprocess.BrokerHandle
	launchID string
}

func (claimRecord) IsClaim() {}

type processRecord struct {
	cmd *exec.Cmd
}

func (processRecord) IsChild() {}

func (s SupervisorAdapter) Claim(ctx context.Context, plan lifecycle.LaunchPlan, probe lifecycle.IdentityProbe) (lifecycle.Claim, error) {
	h, launchID, err := cliprocess.ClaimBroker(ctx, plan.InstanceID, func(pctx context.Context, in cliprocess.Instance) (bool, error) {
		return probe.Matches(pctx, lifecycle.Registration{
			PID:                        in.PID,
			LaunchIdentifier:           in.LaunchIdentifier,
			ConfigDigest:               in.ConfigDigest,
			DeploymentSecurityIdentity: in.DeploymentSecurityIdentity,
			ControlSocketPath:          in.ControlSocketPath,
		})
	})
	if err != nil {
		return nil, err
	}
	return claimRecord{
		plan:     plan,
		h:        h,
		launchID: launchID,
	}, nil
}

func (s SupervisorAdapter) Spawn(ctx context.Context, plan lifecycle.LaunchPlan, claim lifecycle.Claim) (int, lifecycle.Child, error) {
	c := claim.(claimRecord)

	if err := os.MkdirAll(filepath.Dir(plan.LogPath), 0o700); err != nil {
		return 0, nil, fmt.Errorf("create log dir: %w", err)
	}
	logFile, err := os.OpenFile(plan.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, nil, fmt.Errorf("open broker log file: %w", err)
	}

	exe, err := s.ExecPath()
	if err != nil {
		logFile.Close()
		return 0, nil, fmt.Errorf("resolve executable: %w", err)
	}

	cmd := exec.Command(exe, "broker", "start",
		"--internal-child",
		"--launch-identifier", c.launchID,
		"--config-digest", plan.ConfigDigest,
		"--deployment-security-identity", plan.DeploymentSecurityIdentity,
		"--control-socket", plan.ControlSocketPath,
		"--effective-config", plan.EffectiveConfigPath,
	)
	cmd.Dir = plan.ProjectDir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := cmd.Start(); err != nil {
		logFile.Close()
		return 0, nil, fmt.Errorf("start broker child: %w", err)
	}
	logFile.Close()

	if err := os.WriteFile(plan.PIDPath, []byte(fmt.Sprintf("%d", cmd.Process.Pid)), 0o600); err != nil {
		// Just a best effort PID write, mirror child.go's ignore or just pass.
	}

	return cmd.Process.Pid, processRecord{cmd}, nil
}

func (s SupervisorAdapter) Finalize(ctx context.Context, claim lifecycle.Claim, pid int) (lifecycle.Registration, error) {
	c := claim.(claimRecord)
	meta := cliprocess.BrokerMetadata{
		ProjectRoot:                c.plan.ProjectDir,
		EffectiveConfigPath:        c.plan.EffectiveConfigPath,
		ControlSocketPath:          c.plan.ControlSocketPath,
		ConfigDigest:               c.plan.ConfigDigest,
		DeploymentSecurityIdentity: c.plan.DeploymentSecurityIdentity,
		LogPath:                    c.plan.LogPath,
	}
	var err error
	if s.FinalizeBroker != nil {
		err = s.FinalizeBroker(c.h, pid, meta)
	} else {
		err = cliprocess.FinalizeBroker(c.h, pid, meta)
	}
	if err != nil {
		return lifecycle.Registration{}, err
	}
	return lifecycle.Registration{
		PID:                        pid,
		LaunchIdentifier:           c.launchID,
		ConfigDigest:               c.plan.ConfigDigest,
		DeploymentSecurityIdentity: c.plan.DeploymentSecurityIdentity,
		ControlSocketPath:          c.plan.ControlSocketPath,
	}, nil
}

func (SupervisorAdapter) Abandon(ctx context.Context, claim lifecycle.Claim) error {
	c := claim.(claimRecord)
	return cliprocess.Abandon(c.h.Handle)
}

func (SupervisorAdapter) KillUnrecorded(ctx context.Context, child lifecycle.Child) error {
	cmd := child.(processRecord).cmd
	_ = cmd.Process.Signal(syscall.SIGKILL)
	_ = cmd.Wait()
	return nil
}

func (SupervisorAdapter) Release(ctx context.Context, child lifecycle.Child) error {
	cmd := child.(processRecord).cmd
	return cmd.Process.Release()
}

func (SupervisorAdapter) GetRegistration(ctx context.Context, instanceID string) (lifecycle.Registration, error) {
	in, err := cliprocess.Get(instanceID)
	if err != nil {
		if errors.Is(err, cliprocess.ErrNotFound) || errors.Is(err, cliprocess.ErrPendingFinalization) {
			return lifecycle.Registration{}, lifecycle.ErrNotRunning
		}
		return lifecycle.Registration{}, err
	}
	return lifecycle.Registration{
		PID:                        in.PID,
		LaunchIdentifier:           in.LaunchIdentifier,
		ConfigDigest:               in.ConfigDigest,
		DeploymentSecurityIdentity: in.DeploymentSecurityIdentity,
		ControlSocketPath:          in.ControlSocketPath,
	}, nil
}

func (SupervisorAdapter) WaitDeregistered(ctx context.Context, instanceID string, timeout time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	timer := time.NewTimer(200 * time.Millisecond)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	for time.Now().Before(deadline) {
		_, err := cliprocess.Get(instanceID)
		if err != nil {
			if errors.Is(err, cliprocess.ErrNotFound) {
				return true, nil
			}
			return false, err
		}

		timer.Reset(200 * time.Millisecond)
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-timer.C:
		}
	}
	return false, nil
}

func (SupervisorAdapter) DeregisterIfMatches(ctx context.Context, instanceID string, pid int, launchID string) error {
	return cliprocess.DeregisterIfMatchesLaunch(instanceID, pid, launchID)
}

func (SupervisorAdapter) ForceKill(ctx context.Context, pid int) error {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return proc.Signal(syscall.SIGKILL)
}

// ControlAdapter implements lifecycle.Control.
var _ lifecycle.Control = ControlAdapter{}

type ControlAdapter struct{}

// confirmControlSocket rejects a control socket path that cannot belong to a
// reachable broker, and reports a confirmed-missing socket as absence.
//
// The filesystem type check is load-bearing and NOT redundant with the dial
// probe in classifyUnavailable. On Linux, connecting to a regular file or a
// directory yields ECONNREFUSED, indistinguishable from a stale socket; only
// Lstat tells them apart. (Darwin returns ENOTSOCK, which is why a
// Darwin-only experiment makes this check look unnecessary.)
//
// Lstat does not follow symlinks while connect does. The broker owns this path
// and always binds a real socket there, so a symlink is never our endpoint.
func confirmControlSocket(path string) error {
	if path == "" {
		return errors.New("registration has no control socket path")
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return lifecycle.ErrNotRunning
		}
		return fmt.Errorf("inspect control socket %s: %w", path, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("control socket %s is not a socket (mode %s)", path, fi.Mode())
	}
	return nil
}

// classifyUnavailable decides whether an Unavailable RPC result proves the
// broker is gone. It reads typed syscall errors from a direct unix dial rather
// than gRPC error text: an endpoint that is absent (ENOENT) or has no listener
// (ECONNREFUSED) is unreachable and therefore reclaimable. Every other error,
// including EINVAL, EACCES and ENOTSOCK, is ambiguous and never authorizes
// reclaim; the dial error is preserved in the returned diagnostic.
//
// Process liveness is deliberately NOT consulted. The OS can reuse a dead
// broker's exact PID, so a live signal-0 result does not mean this broker is
// running, and gating on it would let a recycled PID block `broker start`
// forever. The control socket is the authoritative liveness oracle here; see
// TestStartReclaimsStaleRegistrationWithUnrelatedLivePID. Reclaim removes only
// the registration directory and never signals the recorded PID, so an
// unreachable-but-live broker is orphaned rather than killed.
func classifyUnavailable(ctx context.Context, reg lifecycle.Registration, rpcErr error) error {
	var d net.Dialer
	probe, dialErr := d.DialContext(ctx, "unix", reg.ControlSocketPath)
	if dialErr == nil {
		probe.Close() //nolint:errcheck // probe only
		return rpcErr
	}
	if errors.Is(dialErr, syscall.ENOENT) || errors.Is(dialErr, syscall.ECONNREFUSED) {
		return lifecycle.ErrNotRunning
	}
	return fmt.Errorf("%w (control socket probe: %v)", rpcErr, dialErr)
}

func (ControlAdapter) Handshake(ctx context.Context, reg lifecycle.Registration) error {
	if err := confirmControlSocket(reg.ControlSocketPath); err != nil {
		return err
	}
	conn, err := DialControlSocket(reg.ControlSocketPath)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = brokerv1.NewBrokerControlClient(conn).Handshake(ctx, &brokerv1.HandshakeRequest{
		Identity: &brokerv1.Identity{
			ServiceKind:                cliprocess.KindBroker,
			Pid:                        int32(reg.PID),
			LaunchIdentifier:           reg.LaunchIdentifier,
			ConfigDigest:               reg.ConfigDigest,
			DeploymentSecurityIdentity: reg.DeploymentSecurityIdentity,
		},
	})
	if err != nil {
		if status.Code(err) == codes.FailedPrecondition {
			return lifecycle.ErrIdentityMismatch
		}
		if status.Code(err) == codes.Unavailable {
			return classifyUnavailable(ctx, reg, err)
		}
		return err
	}
	return nil
}

func (ControlAdapter) WaitReady(ctx context.Context, reg lifecycle.Registration, deadline time.Time) error {
	timer := time.NewTimer(200 * time.Millisecond)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	for time.Now().Before(deadline) {
		ready := func() bool {
			conn, err := DialControlSocket(reg.ControlSocketPath)
			if err != nil {
				return false
			}
			defer conn.Close()
			client := brokerv1.NewBrokerControlClient(conn)

			reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()

			resp, err := client.Status(reqCtx, &brokerv1.StatusRequest{
				Identity: &brokerv1.Identity{
					ServiceKind:                cliprocess.KindBroker,
					Pid:                        int32(reg.PID),
					LaunchIdentifier:           reg.LaunchIdentifier,
					ConfigDigest:               reg.ConfigDigest,
					DeploymentSecurityIdentity: reg.DeploymentSecurityIdentity,
				},
			})
			return err == nil &&
				resp.Process == brokerv1.ProcessState_PROCESS_STATE_RUNNING &&
				resp.Nats == brokerv1.NATSState_NATS_STATE_READY &&
				resp.Jetstream == brokerv1.JetStreamState_JETSTREAM_STATE_READY
		}()
		if ready {
			return nil
		}

		timer.Reset(200 * time.Millisecond)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	return errors.New("timeout waiting for broker to be ready")
}

func (ControlAdapter) Status(ctx context.Context, reg lifecycle.Registration) (lifecycle.StatusResult, error) {
	conn, err := DialControlSocket(reg.ControlSocketPath)
	if err != nil {
		return lifecycle.StatusResult{}, err
	}
	defer conn.Close()
	client := brokerv1.NewBrokerControlClient(conn)
	resp, err := client.Status(ctx, &brokerv1.StatusRequest{
		Identity: &brokerv1.Identity{
			ServiceKind:                cliprocess.KindBroker,
			Pid:                        int32(reg.PID),
			LaunchIdentifier:           reg.LaunchIdentifier,
			ConfigDigest:               reg.ConfigDigest,
			DeploymentSecurityIdentity: reg.DeploymentSecurityIdentity,
		},
	})
	if err != nil {
		return lifecycle.StatusResult{}, err
	}
	var process, nats, jetstream, resources string

	if resp.Process == brokerv1.ProcessState_PROCESS_STATE_RUNNING {
		process = "running"
	} else {
		process = "stopped"
	}

	if resp.Nats == brokerv1.NATSState_NATS_STATE_READY {
		nats = "ready"
	} else if resp.Nats == brokerv1.NATSState_NATS_STATE_STARTING {
		nats = "starting"
	} else {
		nats = "unavailable"
	}

	if resp.Jetstream == brokerv1.JetStreamState_JETSTREAM_STATE_READY {
		jetstream = "ready"
	} else {
		jetstream = "unavailable"
	}

	if resp.Resources == brokerv1.ResourcesState_RESOURCES_STATE_READY {
		resources = "ready"
	} else if resp.Resources == brokerv1.ResourcesState_RESOURCES_STATE_FAILED {
		resources = "failed"
	} else {
		resources = "pending"
	}

	return lifecycle.StatusResult{
		Process:   process,
		NATS:      nats,
		JetStream: jetstream,
		Resources: resources,
	}, nil
}

func (ControlAdapter) SetResourcesFailed(ctx context.Context, reg lifecycle.Registration) error {
	conn, err := DialControlSocket(reg.ControlSocketPath)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = brokerv1.NewBrokerControlClient(conn).SetResourcesState(ctx, &brokerv1.SetResourcesStateRequest{
		Identity: &brokerv1.Identity{
			ServiceKind:                cliprocess.KindBroker,
			Pid:                        int32(reg.PID),
			LaunchIdentifier:           reg.LaunchIdentifier,
			ConfigDigest:               reg.ConfigDigest,
			DeploymentSecurityIdentity: reg.DeploymentSecurityIdentity,
		},
		Resources: brokerv1.ResourcesState_RESOURCES_STATE_FAILED,
	})
	return err
}

func (ControlAdapter) SetResourcesReady(ctx context.Context, reg lifecycle.Registration) error {
	conn, err := DialControlSocket(reg.ControlSocketPath)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = brokerv1.NewBrokerControlClient(conn).SetResourcesState(ctx, &brokerv1.SetResourcesStateRequest{
		Identity: &brokerv1.Identity{
			ServiceKind:                cliprocess.KindBroker,
			Pid:                        int32(reg.PID),
			LaunchIdentifier:           reg.LaunchIdentifier,
			ConfigDigest:               reg.ConfigDigest,
			DeploymentSecurityIdentity: reg.DeploymentSecurityIdentity,
		},
		Resources: brokerv1.ResourcesState_RESOURCES_STATE_READY,
	})
	return err
}

func (ControlAdapter) Shutdown(ctx context.Context, reg lifecycle.Registration) error {
	conn, err := DialControlSocket(reg.ControlSocketPath)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = brokerv1.NewBrokerControlClient(conn).Shutdown(ctx, &brokerv1.ShutdownRequest{
		Identity: &brokerv1.Identity{
			ServiceKind:                cliprocess.KindBroker,
			Pid:                        int32(reg.PID),
			LaunchIdentifier:           reg.LaunchIdentifier,
			ConfigDigest:               reg.ConfigDigest,
			DeploymentSecurityIdentity: reg.DeploymentSecurityIdentity,
		},
	})
	return err
}

// ProvisionerAdapter implements lifecycle.Provisioner.
var _ lifecycle.Provisioner = ProvisionerAdapter{}

type ProvisionerAdapter struct{}

func (ProvisionerAdapter) Provision(ctx context.Context, plan lifecycle.ProvisioningPlan) error {
	snap := plan.Snapshot.(provisionSnapshot).BrokerRenderSnapshot
	return Bootstrap(ctx, snap)
}
