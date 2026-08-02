package cliprocess

import (
	"errors"
	"path/filepath"
	"regexp"
	"time"
)

// RunDirEnv overrides the default run directory. Tests use it to isolate
// the run directory per test instead of touching the real home directory;
// operators can use it to run more than one tracked set of instances on a
// shared host.
const RunDirEnv = "QUNERVE_RUN_DIR"

var (
	// ErrAlreadyRunning is returned by Claim when id already names a live instance.
	ErrAlreadyRunning = errors.New("instance already running")

	// ErrNotFound is returned by Get when id names no tracked instance.
	ErrNotFound = errors.New("no such instance")

	// ErrPendingFinalization is returned by Get when id has been claimed but
	// Finalize has not yet recorded its PID.
	ErrPendingFinalization = errors.New("instance claimed but not yet finalized")

	// ErrClaimSuperseded is returned when a Handle no longer names the current
	// claim generation for its instance ID.
	ErrClaimSuperseded = errors.New("this claim was superseded before it finished")
)

const (
	pidFile                        = "pid"
	configFile                     = "config"
	logFile                        = "log"
	claimFile                      = "claim"
	kindFile                       = "kind"
	launchIDFile                   = "launchid"
	projectRootFile                = "projectroot"
	controlSocketFile              = "controlsocket"
	configDigestFile               = "configdigest"
	deploymentSecurityIdentityFile = "deploymentsecurityidentity"
	brokerLogPathFile              = "brokerlogpath"
)

// KindBroker identifies a managed-broker registration. Kind is empty for
// ordinary registrations created through Claim and Finalize.
const KindBroker = "broker"

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func validID(id string) bool {
	return id != "" && len(id) <= 128 && idPattern.MatchString(id)
}

// Instance describes one tracked instance.
type Instance struct {
	ID         string
	PID        int
	ConfigPath string
	// LogPath is the generic per-instance log for an ordinary registration.
	// A broker registration may override it with its durable project log.
	LogPath   string
	Alive     bool
	StartedAt time.Time

	// The remaining fields are populated only for a typed broker registration.
	Kind                       string
	LaunchIdentifier           string
	ProjectRoot                string
	ControlSocketPath          string
	ConfigDigest               string
	DeploymentSecurityIdentity string
}

// Handle is an opaque, single-use claim generation returned by Claim and
// consumed by Finalize or Abandon.
type Handle struct {
	dir   string
	token string
}

// LogFilePath returns where h's ordinary instance log lives.
func (h Handle) LogFilePath() string { return filepath.Join(h.dir, logFile) }

// BrokerHandle is the distinct handle returned by ClaimBroker and accepted by
// FinalizeBroker. Its embedded Handle permits generic Abandon during rollback.
type BrokerHandle struct {
	Handle
}
