package lifecycle

import (
	"context"
	"errors"
)

var (
	ErrNotRunning       = errors.New("broker is not running")
	ErrIdentityMismatch = errors.New("broker identity mismatch")
)

// StartResult describes the outcome of a successful Start or Restart.
type StartResult struct {
	PID int
}

// StatusResult describes the outcome of a successful Status query.
type StatusResult struct {
	Process   string
	NATS      string
	JetStream string
	Resources string
	Warning   string
}

// StopResult describes the outcome of a successful Stop.
type StopResult struct {
	AlreadyStopped   bool
	NewInstanceFound bool
	ForceKilled      bool
}

// Registration records the launch identity of a managed broker.
type Registration struct {
	PID                        int
	LaunchIdentifier           string
	ConfigDigest               string
	DeploymentSecurityIdentity string
	ControlSocketPath          string
}

// ProvisioningSnapshot is an opaque handle to provisioning state.
type ProvisioningSnapshot interface {
	IsProvisioningSnapshot()
}

// ProvisioningPlan describes the required resources for a broker launch.
type ProvisioningPlan struct {
	Snapshot ProvisioningSnapshot
}

// LaunchPlan contains only values needed to supervise and verify one launch.
type LaunchPlan struct {
	ProjectDir                 string
	InstanceID                 string
	EffectiveConfigPath        string
	ControlSocketPath          string
	LogPath                    string
	PIDPath                    string
	ClientURL                  string
	ConfigDigest               string
	DeploymentSecurityIdentity string
	Unsecured                  bool
	Provisioning               ProvisioningPlan
}

// IdentityProbe describes a bounded identity check against a registration.
type IdentityProbe interface {
	Matches(ctx context.Context, registration Registration) (bool, error)
}
