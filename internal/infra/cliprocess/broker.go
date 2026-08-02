package cliprocess

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
)

// ClaimBroker reserves a typed broker registration and mints its unique
// launch identifier.
func ClaimBroker(ctx context.Context, id string, probe func(context.Context, Instance) (bool, error)) (h BrokerHandle, launchIdentifier string, err error) {
	launchIdentifier, err = newClaimToken()
	if err != nil {
		return BrokerHandle{}, "", fmt.Errorf("mint launch identifier: %w", err)
	}
	inner, err := claim(ctx, id, map[string][]byte{
		kindFile:     []byte(KindBroker),
		launchIDFile: []byte(launchIdentifier),
	}, probe)
	if err != nil {
		return BrokerHandle{}, "", err
	}
	return BrokerHandle{inner}, launchIdentifier, nil
}

// BrokerMetadata is the immutable launch metadata FinalizeBroker records.
type BrokerMetadata struct {
	ProjectRoot                string
	EffectiveConfigPath        string
	ControlSocketPath          string
	ConfigDigest               string
	DeploymentSecurityIdentity string
	// LogPath overrides the generic per-instance log with the broker's
	// durable project log. An empty value retains the generic fallback.
	LogPath string
}

// ErrIncompleteBrokerMetadata reports a missing required metadata field.
var ErrIncompleteBrokerMetadata = errors.New("incomplete broker metadata")

func (m BrokerMetadata) validate() error {
	fields := []struct {
		name  string
		value string
	}{
		{"project root", m.ProjectRoot},
		{"effective config path", m.EffectiveConfigPath},
		{"control socket path", m.ControlSocketPath},
		{"config digest", m.ConfigDigest},
		{"deployment security identity", m.DeploymentSecurityIdentity},
	}
	for _, f := range fields {
		if f.value == "" {
			return fmt.Errorf("%w: missing %s", ErrIncompleteBrokerMetadata, f.name)
		}
	}
	return nil
}

// FinalizeBroker records pid and every required field for h's broker launch.
func FinalizeBroker(h BrokerHandle, pid int, meta BrokerMetadata) error {
	if err := meta.validate(); err != nil {
		return err
	}
	base, id := filepath.Dir(h.dir), filepath.Base(h.dir)
	return withLock(base, id, func() error {
		if err := verifyClaimToken(h.Handle); err != nil {
			return err
		}
		writes := map[string]string{
			configFile:                     meta.EffectiveConfigPath,
			projectRootFile:                meta.ProjectRoot,
			controlSocketFile:              meta.ControlSocketPath,
			configDigestFile:               meta.ConfigDigest,
			deploymentSecurityIdentityFile: meta.DeploymentSecurityIdentity,
			brokerLogPathFile:              meta.LogPath,
		}
		for name, data := range writes {
			if err := os.WriteFile(filepath.Join(h.dir, name), []byte(data), 0o600); err != nil {
				return fmt.Errorf("record %s: %w", name, err)
			}
		}
		if err := os.WriteFile(filepath.Join(h.dir, pidFile), []byte(strconv.Itoa(pid)), 0o600); err != nil {
			return fmt.Errorf("record pid: %w", err)
		}
		return nil
	})
}
