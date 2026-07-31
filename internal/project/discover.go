package project

import (
	"fmt"
	"os"
	"path/filepath"
)

// DiscoverDir resolves the current working directory as the project a
// command runs against, confirming it holds a qunerve.yaml rather than
// searching upward for one: a command reads the project it was invoked in,
// so an ancestor project is never adopted silently.
//
// commandFamily names the caller in the failure message ("sidecar", "broker")
// so a user who ran the command in the wrong directory is told which family
// expects to be run inside a project.
func DiscoverDir(commandFamily string) (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("determine working directory: %w", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "qunerve.yaml")); err != nil {
		return "", fmt.Errorf("%s: no qunerve.yaml found; %s commands run inside a project", dir, commandFamily)
	}
	return dir, nil
}
