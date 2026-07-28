package cliprocess

import (
	"fmt"
	"os"
	"path/filepath"
)

// BaseDir returns the run directory, creating it if necessary.
func BaseDir() (string, error) {
	dir := os.Getenv(RunDirEnv)
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home directory: %w", err)
		}
		dir = filepath.Join(home, ".qunerve", "run")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create run directory: %w", err)
	}
	return dir, nil
}

func instanceDir(base, id string) (string, error) {
	if !validID(id) {
		return "", fmt.Errorf("invalid instance id %q", id)
	}
	return filepath.Join(base, id), nil
}
