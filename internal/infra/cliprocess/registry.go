package cliprocess

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Deregister removes id's tracked state.
func Deregister(id string) error {
	base, err := BaseDir()
	if err != nil {
		return err
	}
	dir, err := instanceDir(base, id)
	if err != nil {
		return err
	}
	return withLock(base, id, func() error {
		return os.RemoveAll(dir)
	})
}

// DeregisterIfMatches removes id only when its PID and config path still
// identify the ordinary registration the caller owns.
func DeregisterIfMatches(id string, pid int, configPath string) error {
	base, err := BaseDir()
	if err != nil {
		return err
	}
	dir, err := instanceDir(base, id)
	if err != nil {
		return err
	}
	return withLock(base, id, func() error {
		curPID, _, err := readPID(dir)
		if err != nil {
			return nil
		}
		if curPID != pid {
			return nil
		}
		curConfig, err := os.ReadFile(filepath.Join(dir, configFile))
		if err != nil || string(curConfig) != configPath {
			return nil
		}
		return os.RemoveAll(dir)
	})
}

// DeregisterIfMatchesLaunch removes a broker registration only when its PID
// and unique launch identifier still identify the launch the caller owns.
func DeregisterIfMatchesLaunch(id string, pid int, launchIdentifier string) error {
	base, err := BaseDir()
	if err != nil {
		return err
	}
	dir, err := instanceDir(base, id)
	if err != nil {
		return err
	}
	return withLock(base, id, func() error {
		curPID, _, err := readPID(dir)
		if err != nil {
			return nil
		}
		if curPID != pid {
			return nil
		}
		tf := readTypedFields(dir)
		if tf.launchIdentifier != launchIdentifier {
			return nil
		}
		return os.RemoveAll(dir)
	})
}

// List returns every finalized, readable tracked instance.
func List() ([]Instance, error) {
	base, err := BaseDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil, fmt.Errorf("read run directory: %w", err)
	}

	instances := make([]Instance, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() || !validID(e.Name()) {
			continue
		}
		id := e.Name()
		var in Instance
		var found bool
		lockErr := withLock(base, id, func() error {
			dir := filepath.Join(base, id)
			pid, startedAt, pidErr := readPID(dir)
			if pidErr != nil {
				return nil
			}
			in = instanceFromDir(id, dir, pid, startedAt, readTypedFields(dir))
			found = true
			return nil
		})
		if lockErr != nil || !found {
			continue
		}
		instances = append(instances, in)
	}
	return instances, nil
}

func instanceFromDir(id, dir string, pid int, startedAt time.Time, tf typedFields) Instance {
	cfg, _ := os.ReadFile(filepath.Join(dir, configFile))
	logPath := filepath.Join(dir, logFile)
	if tf.logPathOverride != "" {
		logPath = tf.logPathOverride
	}
	return Instance{
		ID:                         id,
		PID:                        pid,
		ConfigPath:                 string(cfg),
		LogPath:                    logPath,
		Alive:                      isAlive(pid),
		StartedAt:                  startedAt,
		Kind:                       tf.kind,
		LaunchIdentifier:           tf.launchIdentifier,
		ProjectRoot:                tf.projectRoot,
		ControlSocketPath:          tf.controlSocketPath,
		ConfigDigest:               tf.configDigest,
		DeploymentSecurityIdentity: tf.deploymentSecurityIdentity,
	}
}

// Get returns id's finalized registration and distinguishes absence,
// pending finalization, and corruption.
func Get(id string) (Instance, error) {
	base, err := BaseDir()
	if err != nil {
		return Instance{}, err
	}
	dir, err := instanceDir(base, id)
	if err != nil {
		return Instance{}, err
	}

	var instance Instance
	err = withLock(base, id, func() error {
		info, statErr := os.Stat(dir)
		switch {
		case errors.Is(statErr, fs.ErrNotExist):
			return fmt.Errorf("%w: %s", ErrNotFound, id)
		case statErr != nil:
			return fmt.Errorf("inspect %s: %w", dir, statErr)
		case !info.IsDir():
			return fmt.Errorf("%s exists and is not a directory", dir)
		}

		pid, startedAt, pidErr := readPID(dir)
		if pidErr != nil {
			if errors.Is(pidErr, fs.ErrNotExist) {
				return fmt.Errorf("%w: %s", ErrPendingFinalization, id)
			}
			return fmt.Errorf("%s: corrupt pid file: %w", dir, pidErr)
		}
		if _, cfgErr := os.ReadFile(filepath.Join(dir, configFile)); cfgErr != nil {
			return fmt.Errorf("%s: corrupt or unreadable config: %w", dir, cfgErr)
		}
		tf := readTypedFields(dir)
		if err := tf.validateComplete(); err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
		instance = instanceFromDir(id, dir, pid, startedAt, tf)
		return nil
	})
	if err != nil {
		return Instance{}, err
	}
	return instance, nil
}
