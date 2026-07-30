package lifecycle_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/broker/lifecycle"
)

type fakeEnv struct{}

func (f *fakeEnv) Lock(ctx context.Context, projectDir string) (func(), error) { return func() {}, nil }
func (f *fakeEnv) InstanceID(ctx context.Context, projectDir string) string    { return "test-id" }
func (f *fakeEnv) ResolveLaunch(ctx context.Context, projectDir string) (lifecycle.LaunchPlan, error) {
	return lifecycle.LaunchPlan{InstanceID: "test-id"}, nil
}
func (f *fakeEnv) ComputeDrift(ctx context.Context, projectDir string) (string, error) {
	return "", nil
}
func (f *fakeEnv) LogPath(ctx context.Context, projectDir string) (string, error) {
	return "test.log", nil
}
func (f *fakeEnv) ShowConfig(ctx context.Context, projectDir string) ([]byte, error) { return nil, nil }

type fakeClaim struct{}

func (fakeClaim) IsClaim() {}

type fakeChild struct{}

func (fakeChild) IsChild() {}

type fakeSupervisor struct {
	claimErr    error
	spawnErr    error
	finalizeErr error
	getRegErr   error
	deregErr    error
	killErr     error

	abandonCalled        int
	killUnrecordedCalled int
	deregisterCalled     int
	deregisterInstanceID string
	deregisterPID        int
	deregisterLaunchID   string

	execProbeReg *lifecycle.Registration
	probeMatched bool
	probeErr     error
}

func (f *fakeSupervisor) Claim(ctx context.Context, plan lifecycle.LaunchPlan, probe lifecycle.IdentityProbe) (lifecycle.Claim, error) {
	if f.claimErr != nil {
		return nil, f.claimErr
	}
	if f.execProbeReg != nil && probe != nil {
		f.probeMatched, f.probeErr = probe.Matches(ctx, *f.execProbeReg)
	}
	return fakeClaim{}, nil
}
func (f *fakeSupervisor) Spawn(ctx context.Context, plan lifecycle.LaunchPlan, claim lifecycle.Claim) (int, lifecycle.Child, error) {
	if f.spawnErr != nil {
		return 0, nil, f.spawnErr
	}
	return 123, fakeChild{}, nil
}
func (f *fakeSupervisor) Finalize(ctx context.Context, claim lifecycle.Claim, pid int) (lifecycle.Registration, error) {
	if f.finalizeErr != nil {
		return lifecycle.Registration{}, f.finalizeErr
	}
	return lifecycle.Registration{PID: pid, LaunchIdentifier: "test-launch"}, nil
}
func (f *fakeSupervisor) Abandon(ctx context.Context, claim lifecycle.Claim) error {
	f.abandonCalled++
	return nil
}
func (f *fakeSupervisor) KillUnrecorded(ctx context.Context, child lifecycle.Child) error {
	f.killUnrecordedCalled++
	return f.killErr
}
func (f *fakeSupervisor) Release(ctx context.Context, child lifecycle.Child) error { return nil }
func (f *fakeSupervisor) GetRegistration(ctx context.Context, instanceID string) (lifecycle.Registration, error) {
	if f.getRegErr != nil {
		return lifecycle.Registration{}, f.getRegErr
	}
	return lifecycle.Registration{PID: 123, LaunchIdentifier: "test-launch"}, nil
}
func (f *fakeSupervisor) WaitDeregistered(ctx context.Context, instanceID string, timeout time.Duration) (bool, error) {
	return true, nil
}
func (f *fakeSupervisor) DeregisterIfMatches(ctx context.Context, instanceID string, pid int, launchID string) error {
	f.deregisterCalled++
	f.deregisterInstanceID = instanceID
	f.deregisterPID = pid
	f.deregisterLaunchID = launchID
	return f.deregErr
}
func (f *fakeSupervisor) ForceKill(ctx context.Context, pid int) error { return nil }

type fakeControl struct {
	waitErr            error
	handshakeErr       error
	setResourcesFailed int
}

func (f *fakeControl) Handshake(ctx context.Context, reg lifecycle.Registration) error {
	return f.handshakeErr
}
func (f *fakeControl) WaitReady(ctx context.Context, reg lifecycle.Registration, deadline time.Time) error {
	return f.waitErr
}
func (f *fakeControl) Status(ctx context.Context, reg lifecycle.Registration) (lifecycle.StatusResult, error) {
	return lifecycle.StatusResult{Process: "running", NATS: "ready", JetStream: "ready", Resources: "ready"}, nil
}
func (f *fakeControl) SetResourcesFailed(ctx context.Context, reg lifecycle.Registration) error {
	f.setResourcesFailed++
	return nil
}
func (f *fakeControl) SetResourcesReady(ctx context.Context, reg lifecycle.Registration) error {
	return nil
}
func (f *fakeControl) Shutdown(ctx context.Context, reg lifecycle.Registration) error { return nil }

type fakeProvisioner struct {
	provErr error
}

func (f *fakeProvisioner) Provision(ctx context.Context, plan lifecycle.ProvisioningPlan) error {
	return f.provErr
}

func TestStartSuccess(t *testing.T) {
	svc := lifecycle.NewService(&fakeEnv{}, &fakeSupervisor{}, &fakeControl{}, &fakeProvisioner{}, lifecycle.DefaultPolicy())
	res, err := svc.Start(context.Background(), "/tmp/test")
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if res.PID != 123 {
		t.Errorf("Expected PID 123, got %d", res.PID)
	}
}

func TestStartFailsOnClaim(t *testing.T) {
	expectedErr := errors.New("claim failed")
	svc := lifecycle.NewService(&fakeEnv{}, &fakeSupervisor{claimErr: expectedErr}, &fakeControl{}, &fakeProvisioner{}, lifecycle.DefaultPolicy())
	_, err := svc.Start(context.Background(), "/tmp/test")
	if !errors.Is(err, expectedErr) {
		t.Errorf("Expected err %v, got %v", expectedErr, err)
	}
}

func TestStartFailsOnSpawn(t *testing.T) {
	expectedErr := errors.New("spawn failed")
	sup := &fakeSupervisor{spawnErr: expectedErr}
	svc := lifecycle.NewService(&fakeEnv{}, sup, &fakeControl{}, &fakeProvisioner{}, lifecycle.DefaultPolicy())
	_, err := svc.Start(context.Background(), "/tmp/test")
	if !errors.Is(err, expectedErr) {
		t.Errorf("Expected err %v, got %v", expectedErr, err)
	}
	if sup.abandonCalled != 1 {
		t.Errorf("Expected abandon to be called once, got %d", sup.abandonCalled)
	}
}

func TestStartFailsOnFinalize(t *testing.T) {
	expectedErr := errors.New("finalize failed")
	sup := &fakeSupervisor{finalizeErr: expectedErr}
	svc := lifecycle.NewService(&fakeEnv{}, sup, &fakeControl{}, &fakeProvisioner{}, lifecycle.DefaultPolicy())
	_, err := svc.Start(context.Background(), "/tmp/test")
	if err == nil || !strings.Contains(err.Error(), "finalize failed") {
		t.Errorf("Unexpected error: %v", err)
	}
	if sup.killUnrecordedCalled != 1 {
		t.Errorf("Expected kill unrecorded to be called once, got %d", sup.killUnrecordedCalled)
	}
}

func TestStartFailsWaitReady(t *testing.T) {
	expectedErr := errors.New("waitready failed")
	sup := &fakeSupervisor{}
	svc := lifecycle.NewService(&fakeEnv{}, sup, &fakeControl{waitErr: expectedErr}, &fakeProvisioner{}, lifecycle.DefaultPolicy())
	_, err := svc.Start(context.Background(), "/tmp/test")
	if err == nil || !strings.Contains(err.Error(), "waitready failed") {
		t.Errorf("Unexpected error: %v", err)
	}
	if sup.killUnrecordedCalled != 1 {
		t.Errorf("Expected child killed on waitready fail")
	}
	if sup.deregisterCalled != 1 {
		t.Errorf("Expected deregister on waitready fail")
	}
	if sup.deregisterInstanceID != "test-id" || sup.deregisterLaunchID != "test-launch" || sup.deregisterPID != 123 {
		t.Errorf("Deregister called with wrong arguments")
	}
}

func TestStartFailsProvisioning(t *testing.T) {
	expectedErr := errors.New("provisioning failed")
	ctrl := &fakeControl{}
	sup := &fakeSupervisor{}
	svc := lifecycle.NewService(&fakeEnv{}, sup, ctrl, &fakeProvisioner{provErr: expectedErr}, lifecycle.DefaultPolicy())
	_, err := svc.Start(context.Background(), "/tmp/test")
	if err == nil || !strings.Contains(err.Error(), "provisioning failed") {
		t.Errorf("Unexpected error: %v", err)
	}
	if ctrl.setResourcesFailed != 1 {
		t.Errorf("Expected SetResourcesFailed called once")
	}
	if sup.killUnrecordedCalled != 1 {
		t.Errorf("Expected child killed on provisioning fail")
	}
}

func TestRollbackCleanupFailureReported(t *testing.T) {
	expectedErr := errors.New("waitready failed")
	sup := &fakeSupervisor{killErr: errors.New("kill oops"), deregErr: errors.New("dereg oops")}
	svc := lifecycle.NewService(&fakeEnv{}, sup, &fakeControl{waitErr: expectedErr}, &fakeProvisioner{}, lifecycle.DefaultPolicy())
	_, err := svc.Start(context.Background(), "/tmp/test")
	if err == nil {
		t.Fatalf("Expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "kill oops") || !strings.Contains(msg, "dereg oops") {
		t.Errorf("Expected error to contain cleanup failures, got: %s", msg)
	}
}

func TestRestartFailsOnCorruptRegistry(t *testing.T) {
	expectedErr := errors.New("corrupt registry")
	sup := &fakeSupervisor{getRegErr: expectedErr}
	svc := lifecycle.NewService(&fakeEnv{}, sup, &fakeControl{}, &fakeProvisioner{}, lifecycle.DefaultPolicy())
	_, err := svc.Restart(context.Background(), "/tmp/test")
	if !errors.Is(err, expectedErr) {
		t.Errorf("Expected err %v, got %v", expectedErr, err)
	}
}

func TestStopAlreadyStopped(t *testing.T) {
	sup := &fakeSupervisor{getRegErr: lifecycle.ErrNotRunning}
	svc := lifecycle.NewService(&fakeEnv{}, sup, &fakeControl{}, &fakeProvisioner{}, lifecycle.DefaultPolicy())
	res, err := svc.Stop(context.Background(), "/tmp/test", false)
	if err != nil {
		t.Errorf("Unexpected error: %v", err)
	}
	if !res.AlreadyStopped {
		t.Errorf("Expected AlreadyStopped to be true")
	}
}

func TestProbeMissingSocketPermitsReclaim(t *testing.T) {
	sup := &fakeSupervisor{execProbeReg: &lifecycle.Registration{}}
	ctrl := &fakeControl{handshakeErr: lifecycle.ErrNotRunning}
	svc := lifecycle.NewService(&fakeEnv{}, sup, ctrl, &fakeProvisioner{}, lifecycle.DefaultPolicy())
	_, _ = svc.Start(context.Background(), "/tmp/test")
	if sup.probeMatched != false || sup.probeErr != nil {
		t.Errorf("Expected probe to return false, nil (permitting reclaim), got matched=%v, err=%v", sup.probeMatched, sup.probeErr)
	}
}

func TestProbePermissionDeniedRefusesReclaim(t *testing.T) {
	expectedErr := errors.New("permission denied")
	sup := &fakeSupervisor{execProbeReg: &lifecycle.Registration{}}
	ctrl := &fakeControl{handshakeErr: expectedErr}
	svc := lifecycle.NewService(&fakeEnv{}, sup, ctrl, &fakeProvisioner{}, lifecycle.DefaultPolicy())
	_, _ = svc.Start(context.Background(), "/tmp/test")
	if sup.probeMatched != false || sup.probeErr != expectedErr {
		t.Errorf("Expected probe to return false, err (refusing reclaim), got matched=%v, err=%v", sup.probeMatched, sup.probeErr)
	}
}

func TestProbeTemporaryTransportFailureRefusesReclaim(t *testing.T) {
	expectedErr := errors.New("deadline exceeded")
	sup := &fakeSupervisor{execProbeReg: &lifecycle.Registration{}}
	ctrl := &fakeControl{handshakeErr: expectedErr}
	svc := lifecycle.NewService(&fakeEnv{}, sup, ctrl, &fakeProvisioner{}, lifecycle.DefaultPolicy())
	_, _ = svc.Start(context.Background(), "/tmp/test")
	if sup.probeMatched != false || sup.probeErr != expectedErr {
		t.Errorf("Expected probe to return false, err (refusing reclaim), got matched=%v, err=%v", sup.probeMatched, sup.probeErr)
	}
}

func TestProbeIdentityMismatchPermitsMetadataReclaim(t *testing.T) {
	sup := &fakeSupervisor{execProbeReg: &lifecycle.Registration{}}
	ctrl := &fakeControl{handshakeErr: lifecycle.ErrIdentityMismatch}
	svc := lifecycle.NewService(&fakeEnv{}, sup, ctrl, &fakeProvisioner{}, lifecycle.DefaultPolicy())
	_, _ = svc.Start(context.Background(), "/tmp/test")
	if sup.probeMatched != false || sup.probeErr != nil {
		t.Errorf("Expected probe to return false, nil (permitting reclaim without signaling), got matched=%v, err=%v", sup.probeMatched, sup.probeErr)
	}
}
