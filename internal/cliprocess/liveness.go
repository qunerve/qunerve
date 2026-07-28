package cliprocess

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// aliveInDir reports whether dir's finalized registration is live. Missing
// PID state is pending and reclaimable; corruption is an error. A configured
// broker verifier is authoritative over the PID probe in both directions.
func aliveInDir(dir string) (bool, error) {
	pid, startedAt, err := readPID(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("inspect existing claim in %s: %w", dir, err)
	}
	tf := readTypedFields(dir)
	if tf.kind == KindBroker && BrokerLivenessVerifier != nil {
		in := instanceFromDir(filepath.Base(dir), dir, pid, startedAt, tf)
		return BrokerLivenessVerifier(in), nil
	}
	return isAlive(pid), nil
}

// BrokerLivenessVerifier, when set, is authoritative for typed broker
// registrations regardless of the recorded PID probe's result.
var BrokerLivenessVerifier func(in Instance) bool

type typedFields struct {
	kind                       string
	launchIdentifier           string
	projectRoot                string
	controlSocketPath          string
	configDigest               string
	deploymentSecurityIdentity string
	logPathOverride            string
}

var errIncompleteBrokerRegistration = errors.New("incomplete broker registration")

func (tf typedFields) validateComplete() error {
	if tf.kind != KindBroker {
		return nil
	}
	fields := []struct {
		name  string
		value string
	}{
		{"launch identifier", tf.launchIdentifier},
		{"project root", tf.projectRoot},
		{"control socket path", tf.controlSocketPath},
		{"config digest", tf.configDigest},
		{"deployment security identity", tf.deploymentSecurityIdentity},
	}
	for _, f := range fields {
		if f.value == "" {
			return fmt.Errorf("%w: missing %s", errIncompleteBrokerRegistration, f.name)
		}
	}
	return nil
}

func readTypedFields(dir string) typedFields {
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return ""
		}
		return string(b)
	}
	return typedFields{
		kind:                       read(kindFile),
		launchIdentifier:           read(launchIDFile),
		projectRoot:                read(projectRootFile),
		controlSocketPath:          read(controlSocketFile),
		configDigest:               read(configDigestFile),
		deploymentSecurityIdentity: read(deploymentSecurityIdentityFile),
		logPathOverride:            read(brokerLogPathFile),
	}
}

func readPID(dir string) (pid int, startedAt time.Time, err error) {
	path := filepath.Join(dir, pidFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, time.Time{}, err
	}
	pid, err = strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0, time.Time{}, fmt.Errorf("malformed pid file: %w", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return 0, time.Time{}, err
	}
	return pid, info.ModTime(), nil
}

func isAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}
