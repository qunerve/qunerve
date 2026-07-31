package project

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrLegacyLocalState reports a local root that still stores runtime state in
// project/.qunerve. Resolving the root-level state directory while that tree
// exists would strand its JetStream data and broker identity behind a state
// root nothing reads, so resolution refuses instead. Moving the tree is a
// deliberate operator action: nothing here relocates durable data on a
// project's behalf.
var ErrLegacyLocalState = errors.New("local project uses the legacy project/.qunerve state layout")

// legacyStateGuidance names the exact operator steps that clear
// ErrLegacyLocalState, since refusing without them would leave a project
// unusable with no stated way forward.
const legacyStateGuidance = `Move it to the Qunerve root, which now owns all local state for this project:

  qunerve broker stop            # from the project directory, if a broker is running
  mv %s %s

Then confirm broker/broker.conf's jetstream store_dir points at %s.`

// ResolveStateRoot returns the one local-state directory belonging to
// projectDir. A project directly beneath a recognized Qunerve root uses the
// root's .qunerve directory; a delivered standalone project keeps state in
// project/.qunerve. It never searches upward, so an unrelated parent cannot
// become a state root by accident.
func ResolveStateRoot(projectDir string) (string, error) {
	absProjectDir, err := filepath.Abs(projectDir)
	if err != nil {
		return "", fmt.Errorf("make project directory absolute: %w", err)
	}
	if isLocalRootProject(absProjectDir) {
		rootState := filepath.Join(filepath.Dir(absProjectDir), ".qunerve")
		legacy := filepath.Join(absProjectDir, ".qunerve")
		if _, err := os.Lstat(legacy); err == nil {
			return "", fmt.Errorf("%w at %s.\n\n"+legacyStateGuidance,
				ErrLegacyLocalState, legacy, legacy, rootState,
				filepath.Join("..", ".qunerve", "broker", "jetstream"))
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("inspect legacy state path %s: %w", legacy, err)
		}
		return rootState, nil
	}
	return filepath.Join(absProjectDir, ".qunerve"), nil
}

// isLocalRootProject reports whether projectDir is the project/ child of a
// Qunerve root that owns its state.
//
// The marker is the root's own .qunerve directory, and deliberately nothing
// else. A runtime receives only the pieces it needs — project/ read-only, the
// required .qunerve subtrees read-write, and auth/bundle/ read-only — never
// the aggregate root, so anything else that happens to sit beside the project
// in a source tree, such as .gitignore, is absent exactly where resolution
// must still choose the same state root a host command chose.
func isLocalRootProject(projectDir string) bool {
	if filepath.Base(projectDir) != "project" {
		return false
	}
	return isRealDir(filepath.Join(filepath.Dir(projectDir), ".qunerve"))
}

func isRealDir(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

// RelativeStatePath expresses a path below stateRoot from projectDir.
func RelativeStatePath(projectDir, stateRoot string, elems ...string) (string, error) {
	target := filepath.Join(append([]string{stateRoot}, elems...)...)
	rel, err := filepath.Rel(projectDir, target)
	if err != nil {
		return "", fmt.Errorf("relate state path %s to project %s: %w", target, projectDir, err)
	}
	return rel, nil
}
