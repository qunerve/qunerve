package project

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveStateRootSelectsLocalRootOnlyForRecognizedDirectProject(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")
	projectDir := filepath.Join(root, "project")
	if err := os.MkdirAll(filepath.Join(root, ".qunerve"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("/.qunerve/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(projectDir, 0o700); err != nil {
		t.Fatal(err)
	}

	got, err := ResolveStateRoot(projectDir)
	if err != nil {
		t.Fatalf("ResolveStateRoot: %v", err)
	}
	if want := filepath.Join(root, ".qunerve"); got != want {
		t.Errorf("state root = %q, want %q", got, want)
	}

	standalone := filepath.Join(t.TempDir(), "project")
	if err := os.Mkdir(standalone, 0o700); err != nil {
		t.Fatal(err)
	}
	got, err = ResolveStateRoot(standalone)
	if err != nil {
		t.Fatalf("ResolveStateRoot standalone: %v", err)
	}
	if want := filepath.Join(standalone, ".qunerve"); got != want {
		t.Errorf("standalone state root = %q, want %q", got, want)
	}
}

// A runtime container receives project/, the required .qunerve subtrees, and
// auth/bundle/ — never the aggregate root — so nothing that merely sits beside
// the project in a source tree may decide which state root is chosen. Were
// .gitignore part of the marker, a container would silently resolve its
// read-only project mount as the state root instead.
func TestResolveStateRootSelectsLocalRootWithoutSourceTreeFiles(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")
	projectDir := filepath.Join(root, "project")
	if err := os.MkdirAll(filepath.Join(root, ".qunerve", "run"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(projectDir, 0o700); err != nil {
		t.Fatal(err)
	}

	got, err := ResolveStateRoot(projectDir)
	if err != nil {
		t.Fatalf("ResolveStateRoot: %v", err)
	}
	if want := filepath.Join(root, ".qunerve"); got != want {
		t.Errorf("state root = %q, want %q", got, want)
	}
}

// A symlink standing in for the root's state directory must not make an
// arbitrary parent into a state root.
func TestResolveStateRootIgnoresSymlinkedRootState(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")
	projectDir := filepath.Join(root, "project")
	if err := os.MkdirAll(projectDir, 0o700); err != nil {
		t.Fatal(err)
	}
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, filepath.Join(root, ".qunerve")); err != nil {
		t.Fatal(err)
	}

	got, err := ResolveStateRoot(projectDir)
	if err != nil {
		t.Fatalf("ResolveStateRoot: %v", err)
	}
	if want := filepath.Join(projectDir, ".qunerve"); got != want {
		t.Errorf("state root = %q, want the standalone %q", got, want)
	}
}

func TestResolveStateRootRefusesLegacyLocalState(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")
	projectDir := filepath.Join(root, "project")
	if err := os.MkdirAll(filepath.Join(root, ".qunerve"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("/.qunerve/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(projectDir, ".qunerve"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveStateRoot(projectDir); !errors.Is(err, ErrLegacyLocalState) {
		t.Fatalf("ResolveStateRoot error = %v, want ErrLegacyLocalState", err)
	}
}

func TestNewAndCreateSidecarUseRootLocalState(t *testing.T) {
	root := filepath.Join(t.TempDir(), "qunerve")
	if err := os.MkdirAll(filepath.Join(root, ".qunerve"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte("/.qunerve/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	projectDir := filepath.Join(root, "project")
	if err := New(NewOptions{Name: "amazon", Target: projectDir, InvocationDir: root}); err != nil {
		t.Fatalf("New: %v", err)
	}
	brokerConf, err := os.ReadFile(filepath.Join(projectDir, "broker", "broker.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(brokerConf), `store_dir: "../.qunerve/broker/jetstream"`) {
		t.Errorf("broker.conf does not use root-local state:\n%s", brokerConf)
	}
	if _, err := CreateSidecar(projectDir, "api"); err != nil {
		t.Fatalf("CreateSidecar: %v", err)
	}
	sidecar, err := os.ReadFile(filepath.Join(projectDir, "sidecars", "api.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sidecar), "ipc_socket_path: ../.qunerve/run/api.sock") {
		t.Errorf("sidecar does not use root-local state:\n%s", sidecar)
	}
	if _, err := os.Stat(filepath.Join(projectDir, ".qunerve")); !os.IsNotExist(err) {
		t.Errorf("project/.qunerve exists after local-root creation: %v", err)
	}
}
