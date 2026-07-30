package cliprocess

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

func newClaimToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate claim token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// verifyClaimToken confirms h still names the current claim generation.
// Callers hold the instance lock across this check and their mutation.
func verifyClaimToken(h Handle) error {
	cur, err := os.ReadFile(filepath.Join(h.dir, claimFile))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrClaimSuperseded, err)
	}
	if string(cur) != h.token {
		return fmt.Errorf("%w: %s was reclaimed by a different caller", ErrClaimSuperseded, h.dir)
	}
	return nil
}

// Claim atomically reserves id for a new ordinary instance.
func Claim(ctx context.Context, id string) (Handle, error) {
	return claim(ctx, id, nil, nil)
}

func claim(ctx context.Context, id string, extra map[string][]byte, probe func(context.Context, Instance) (bool, error)) (Handle, error) {
	base, err := BaseDir()
	if err != nil {
		return Handle{}, err
	}
	dir, err := instanceDir(base, id)
	if err != nil {
		return Handle{}, err
	}

	writeExtra := func() error {
		for name, data := range extra {
			if writeErr := os.WriteFile(filepath.Join(dir, name), data, 0o600); writeErr != nil {
				return fmt.Errorf("record %s: %w", name, writeErr)
			}
		}
		return nil
	}

	var h Handle
	err = withLock(base, id, func() error {
		token, tokErr := newClaimToken()
		if tokErr != nil {
			return tokErr
		}

		if mkErr := os.Mkdir(dir, 0o700); mkErr == nil {
			if writeErr := os.WriteFile(filepath.Join(dir, claimFile), []byte(token), 0o600); writeErr != nil {
				os.RemoveAll(dir) //nolint:errcheck // rolling back a failed claim
				return fmt.Errorf("record claim token: %w", writeErr)
			}
			if writeErr := writeExtra(); writeErr != nil {
				os.RemoveAll(dir) //nolint:errcheck // rolling back a failed claim
				return writeErr
			}
			h = Handle{dir: dir, token: token}
			return nil
		} else if !errors.Is(mkErr, fs.ErrExist) {
			return fmt.Errorf("claim instance %q: %w", id, mkErr)
		}

		alive, aliveErr := aliveInDir(ctx, dir, probe)
		if aliveErr != nil {
			return aliveErr
		}
		if alive {
			return fmt.Errorf("%w: %s", ErrAlreadyRunning, id)
		}
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			return fmt.Errorf("reclaim stale instance %q: %w", id, rmErr)
		}
		if mkErr := os.Mkdir(dir, 0o700); mkErr != nil {
			return fmt.Errorf("claim instance %q after reclaim: %w", id, mkErr)
		}
		if writeErr := os.WriteFile(filepath.Join(dir, claimFile), []byte(token), 0o600); writeErr != nil {
			os.RemoveAll(dir) //nolint:errcheck // rolling back a failed claim
			return fmt.Errorf("record claim token: %w", writeErr)
		}
		if writeErr := writeExtra(); writeErr != nil {
			os.RemoveAll(dir) //nolint:errcheck // rolling back a failed claim
			return writeErr
		}
		h = Handle{dir: dir, token: token}
		return nil
	})
	if err != nil {
		return Handle{}, err
	}
	return h, nil
}

// Finalize records the child PID and config path if h still owns the claim.
func Finalize(h Handle, pid int, configPath string) error {
	base, id := filepath.Dir(h.dir), filepath.Base(h.dir)
	return withLock(base, id, func() error {
		if err := verifyClaimToken(h); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(h.dir, configFile), []byte(configPath), 0o600); err != nil {
			return fmt.Errorf("record config path: %w", err)
		}
		if err := os.WriteFile(filepath.Join(h.dir, pidFile), []byte(strconv.Itoa(pid)), 0o600); err != nil {
			return fmt.Errorf("record pid: %w", err)
		}
		return nil
	})
}

// Abandon removes h's unfinished claim. It does nothing if a later claim
// generation has already superseded h.
func Abandon(h Handle) error {
	base, id := filepath.Dir(h.dir), filepath.Base(h.dir)
	return withLock(base, id, func() error {
		if err := verifyClaimToken(h); err != nil {
			return nil
		}
		return os.RemoveAll(h.dir)
	})
}
