package lifecycle

import (
	"context"
	"time"
)

// Environment owns preparation and project-local state.
type Environment interface {
	Lock(ctx context.Context, projectDir string) (func(), error)
	InstanceID(ctx context.Context, projectDir string) string
	ResolveLaunch(ctx context.Context, projectDir string) (LaunchPlan, error)
	ComputeDrift(ctx context.Context, projectDir string) (string, error)
	LogPath(ctx context.Context, projectDir string) (string, error)
	ShowConfig(ctx context.Context, projectDir string) ([]byte, error)
}

type Claim interface {
	IsClaim()
}

type Child interface {
	IsChild()
}

// Supervisor owns operating-system process and registration mechanics.
type Supervisor interface {
	Claim(ctx context.Context, plan LaunchPlan, probe IdentityProbe) (Claim, error)
	Spawn(ctx context.Context, plan LaunchPlan, claim Claim) (int, Child, error)
	Finalize(ctx context.Context, claim Claim, pid int) (Registration, error)
	Abandon(ctx context.Context, claim Claim) error
	KillUnrecorded(ctx context.Context, child Child) error
	Release(ctx context.Context, child Child) error
	GetRegistration(ctx context.Context, instanceID string) (Registration, error)
	WaitDeregistered(ctx context.Context, instanceID string, timeout time.Duration) (bool, error)
	DeregisterIfMatches(ctx context.Context, instanceID string, pid int, launchID string) error
	ForceKill(ctx context.Context, pid int) error
}

// Control owns the parent-side client for the broker's owner-only socket.
type Control interface {
	Handshake(ctx context.Context, reg Registration) error
	WaitReady(ctx context.Context, reg Registration, deadline time.Time) error
	Status(ctx context.Context, reg Registration) (StatusResult, error)
	SetResourcesFailed(ctx context.Context, reg Registration) error
	SetResourcesReady(ctx context.Context, reg Registration) error
	Shutdown(ctx context.Context, reg Registration) error
}

// Provisioner owns one bounded parent-side provisioning operation.
type Provisioner interface {
	Provision(ctx context.Context, plan ProvisioningPlan) error
}

// Clock allows injecting time for tests.
type Clock interface {
	Now() time.Time
}
