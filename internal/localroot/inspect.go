package localroot

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/qunerve/qunerve/internal/auth/workspace"
)

// rootChildEntries are the only names qunerve new, qunerve init, and
// qunerve auth new tolerate already existing at a Qunerve root.
var rootChildEntries = map[string]bool{
	".gitignore": true,
	".qunerve":   true,
	"auth":       true,
	"project":    true,
}

// isRecognizedRoot reports whether root appears to be a Qunerve root
// (contains .qunerve) or an empty directory safe to initialize.
func isRecognizedRoot(root string) (bool, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return false, fmt.Errorf("inspect %s: %w", root, err)
	}
	if len(entries) == 0 {
		return true, nil
	}
	for _, e := range entries {
		if e.Name() == ".qunerve" && e.IsDir() {
			return true, nil
		}
	}
	// Fallback for legacy roots that might be missing .qunerve
	hasLegacy := false
	for _, e := range entries {
		if rootChildEntries[e.Name()] {
			hasLegacy = true
		} else {
			return false, nil
		}
	}
	return hasLegacy, nil
}

// projectState classifies root/project.
type projectState int

const (
	projectAbsent projectState = iota
	projectValid
	projectInvalid
)

// inspectProject classifies root/project: absent, a directory containing a
// regular qunerve.yaml (recognized as a project), or anything else.
func inspectProject(root string) (projectState, error) {
	dir := filepath.Join(root, "project")
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return projectAbsent, nil
		}
		return projectInvalid, err
	}
	if !info.IsDir() {
		return projectInvalid, nil
	}

	qkInfo, err := os.Stat(filepath.Join(dir, "qunerve.yaml"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return projectInvalid, nil
		}
		return projectInvalid, err
	}
	if qkInfo.Mode().IsRegular() {
		return projectValid, nil
	}
	return projectInvalid, nil
}

// authState classifies root/auth.
type authState int

const (
	authAbsent authState = iota
	authIssued
	authConfigOnly
	authInvalid
)

// inspectAuth classifies root/auth.
func inspectAuth(root string) (authState, error) {
	dir := filepath.Join(root, "auth")
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return authAbsent, nil
		}
		return authInvalid, err
	}
	if !info.IsDir() {
		return authInvalid, nil
	}
	if _, err := workspace.Open(dir); err == nil {
		return authIssued, nil
	}
	if err := workspace.CheckConfigOnly(dir); err == nil {
		return authConfigOnly, nil
	}
	return authInvalid, nil
}
