package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"time"
)

type Policy struct {
	StartupWaitDeadline      time.Duration
	StopTimeout              time.Duration
	LivenessHandshakeTimeout time.Duration
	Clock                    Clock
}

func DefaultPolicy() Policy {
	return Policy{
		StartupWaitDeadline:      25 * time.Second, // NATS startup + margin
		StopTimeout:              30 * time.Second,
		LivenessHandshakeTimeout: 2 * time.Second,
		Clock:                    defaultClock{},
	}
}

// Service owns the command-independent use cases for the managed broker.
type Service struct {
	env         Environment
	supervisor  Supervisor
	control     Control
	provisioner Provisioner
	policy      Policy
}

// NewService configures a broker lifecycle service.
func NewService(env Environment, supervisor Supervisor, control Control, provisioner Provisioner, policy Policy) *Service {
	if policy.Clock == nil {
		policy.Clock = defaultClock{}
	}
	return &Service{
		env:         env,
		supervisor:  supervisor,
		control:     control,
		provisioner: provisioner,
		policy:      policy,
	}
}

// ShowConfig shows the resolved effective broker configuration without publishing it.
func (s *Service) ShowConfig(ctx context.Context, projectDir string) ([]byte, error) {
	return s.env.ShowConfig(ctx, projectDir)
}

// ValidateConfig validates and publishes the effective configuration without starting a broker.
func (s *Service) ValidateConfig(ctx context.Context, projectDir string) error {
	_, err := s.env.ResolveLaunch(ctx, projectDir)
	return err
}

type controlProbe struct {
	control Control
	timeout time.Duration
}

func (c controlProbe) Matches(ctx context.Context, reg Registration) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	err := c.control.Handshake(ctx, reg)
	if err == nil {
		return true, nil
	}
	if errors.Is(err, ErrIdentityMismatch) || errors.Is(err, ErrNotRunning) {
		return false, nil
	}
	return false, err
}

// Start starts one managed broker and returns only after full readiness.
func (s *Service) Start(ctx context.Context, projectDir string) (StartResult, error) {
	unlock, err := s.env.Lock(ctx, projectDir)
	if err != nil {
		return StartResult{}, err
	}
	defer unlock() //nolint:errcheck // best-effort
	return s.startLocked(ctx, projectDir)
}

func (s *Service) startLocked(ctx context.Context, projectDir string) (StartResult, error) {
	plan, err := s.env.ResolveLaunch(ctx, projectDir)
	if err != nil {
		return StartResult{}, err
	}

	claim, err := s.supervisor.Claim(ctx, plan, controlProbe{control: s.control, timeout: s.policy.LivenessHandshakeTimeout})
	if err != nil {
		return StartResult{}, err
	}

	pid, child, err := s.supervisor.Spawn(ctx, plan, claim)
	if err != nil {
		if abandonErr := s.supervisor.Abandon(ctx, claim); abandonErr != nil {
			return StartResult{}, fmt.Errorf("spawn broker: %w (cleanup failed: %v)", err, abandonErr)
		}
		return StartResult{}, err
	}

	reg, err := s.supervisor.Finalize(ctx, claim, pid)
	if err != nil {
		if killErr := s.supervisor.KillUnrecorded(ctx, child); killErr != nil {
			return StartResult{}, fmt.Errorf("broker child (pid %d) started but was not recorded (%v), and could not be killed: %w", pid, err, killErr)
		}
		return StartResult{}, fmt.Errorf("broker child started (pid %d) but was not recorded, and was terminated: %w", pid, err)
	}

	deadline := s.policy.Clock.Now().Add(s.policy.StartupWaitDeadline)

	// Wait for control socket handshake and NATS readiness
	if err := s.control.WaitReady(ctx, reg, deadline); err != nil {
		return StartResult{}, s.rollback(ctx, plan.InstanceID, reg.PID, reg.LaunchIdentifier, child, fmt.Errorf("broker did not become ready: %w", err))
	}

	// Provisioning
	bootstrapCtx, bootstrapCancel := context.WithDeadline(ctx, deadline)
	err = s.provisioner.Provision(bootstrapCtx, plan.Provisioning)
	bootstrapCancel()
	if err != nil {
		s.control.SetResourcesFailed(ctx, reg) //nolint:errcheck // best effort
		return StartResult{}, s.rollback(ctx, plan.InstanceID, reg.PID, reg.LaunchIdentifier, child, fmt.Errorf("bootstrap: %w", err))
	}

	if err := s.control.SetResourcesReady(ctx, reg); err != nil {
		return StartResult{}, s.rollback(ctx, plan.InstanceID, reg.PID, reg.LaunchIdentifier, child, fmt.Errorf("report resources ready: %w", err))
	}

	// Double check full status
	statusCtx, statusCancel := context.WithTimeout(ctx, 2*time.Second)
	status, err := s.control.Status(statusCtx, reg)
	statusCancel()
	if err != nil {
		return StartResult{}, s.rollback(ctx, plan.InstanceID, reg.PID, reg.LaunchIdentifier, child, fmt.Errorf("confirm final status: %w", err))
	}
	if status.Process != "running" || status.NATS != "ready" || status.JetStream != "ready" || status.Resources != "ready" {
		return StartResult{}, s.rollback(ctx, plan.InstanceID, reg.PID, reg.LaunchIdentifier, child, fmt.Errorf("broker did not confirm full readiness: %+v", status))
	}

	if err := s.supervisor.Release(ctx, child); err != nil {
		return StartResult{}, fmt.Errorf("release broker child process: %w", err)
	}

	return StartResult{PID: pid}, nil
}

func (s *Service) rollback(ctx context.Context, instanceID string, pid int, launchID string, child Child, cause error) error {
	killErr := s.supervisor.KillUnrecorded(ctx, child) // Will kill the process
	deregErr := s.supervisor.DeregisterIfMatches(ctx, instanceID, pid, launchID)

	if killErr != nil || deregErr != nil {
		return fmt.Errorf("%w (cleanup failed: kill=%v, deregister=%v)", cause, killErr, deregErr)
	}
	return cause
}

// Status reports live process, NATS, JetStream, and resource state.
func (s *Service) Status(ctx context.Context, projectDir string) (StatusResult, error) {
	id := s.env.InstanceID(ctx, projectDir)
	reg, err := s.supervisor.GetRegistration(ctx, id)
	if err != nil {
		return StatusResult{}, err
	}

	status, err := s.control.Status(ctx, reg)
	if err != nil {
		return StatusResult{}, err
	}

	drift, err := s.env.ComputeDrift(ctx, projectDir)
	if err == nil && drift != reg.ConfigDigest {
		status.Warning = "configuration changed since this broker was started; restart required to apply it"
	}
	return status, nil
}

// LogPath locates the durable broker log.
func (s *Service) LogPath(ctx context.Context, projectDir string) (string, error) {
	return s.env.LogPath(ctx, projectDir)
}

// Stop gracefully stops the exact registered launch.
func (s *Service) Stop(ctx context.Context, projectDir string, force bool) (StopResult, error) {
	unlock, err := s.env.Lock(ctx, projectDir)
	if err != nil {
		return StopResult{}, err
	}
	defer unlock() //nolint:errcheck // best effort
	return s.stopLocked(ctx, projectDir, force)
}

func (s *Service) stopLocked(ctx context.Context, projectDir string, force bool) (StopResult, error) {
	id := s.env.InstanceID(ctx, projectDir)
	reg, err := s.supervisor.GetRegistration(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotRunning) {
			return StopResult{AlreadyStopped: true}, nil
		}
		return StopResult{}, err
	}

	// Perform graceful shutdown over control socket
	if err := s.control.Handshake(ctx, reg); err != nil {
		return StopResult{}, fmt.Errorf("broker is not running (control-socket handshake failed): %w", err)
	}

	if err := s.control.Shutdown(ctx, reg); err != nil {
		return StopResult{}, fmt.Errorf("request shutdown: %w", err)
	}

	stopped, err := s.supervisor.WaitDeregistered(ctx, id, s.policy.StopTimeout)
	if err != nil {
		return StopResult{}, fmt.Errorf("check whether broker stopped: %w", err)
	}
	if stopped {
		return StopResult{}, nil
	}

	if !force {
		return StopResult{}, fmt.Errorf("broker did not stop within %s (retry with --force to send SIGKILL)", s.policy.StopTimeout)
	}

	// Re-verify before force kill
	reReg, err := s.supervisor.GetRegistration(ctx, id)
	if err != nil {
		return StopResult{}, err
	}
	if reReg.PID != reg.PID || reReg.LaunchIdentifier != reg.LaunchIdentifier {
		return StopResult{NewInstanceFound: true}, nil
	}

	if err := s.control.Handshake(ctx, reReg); err != nil {
		return StopResult{}, fmt.Errorf("could not verify pid %d still belongs to this broker before force-killing it: %w", reReg.PID, err)
	}

	if err := s.supervisor.ForceKill(ctx, reReg.PID); err != nil {
		return StopResult{}, fmt.Errorf("force-kill broker (pid %d): %w", reReg.PID, err)
	}

	if err := s.supervisor.DeregisterIfMatches(ctx, id, reReg.PID, reReg.LaunchIdentifier); err != nil {
		return StopResult{}, fmt.Errorf("deregister broker after force-kill: %w", err)
	}

	return StopResult{ForceKilled: true}, nil
}

// Restart restarts under one continuous project lock.
func (s *Service) Restart(ctx context.Context, projectDir string) (StartResult, error) {
	unlock, err := s.env.Lock(ctx, projectDir)
	if err != nil {
		return StartResult{}, err
	}
	defer unlock() //nolint:errcheck // best effort

	id := s.env.InstanceID(ctx, projectDir)
	reg, err := s.supervisor.GetRegistration(ctx, id)
	if err != nil && !errors.Is(err, ErrNotRunning) {
		return StartResult{}, fmt.Errorf("restart: read registration: %w", err)
	}
	if err == nil {
		// Try handshake to confirm alive
		if hsErr := s.control.Handshake(ctx, reg); hsErr == nil {
			if _, stopErr := s.stopLocked(ctx, projectDir, false); stopErr != nil {
				return StartResult{}, fmt.Errorf("restart: %w", stopErr)
			}
		}
	}

	return s.startLocked(ctx, projectDir)
}

type defaultClock struct{}

func (defaultClock) Now() time.Time { return time.Now() }
