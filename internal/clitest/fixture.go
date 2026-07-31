package clitest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/qunerve/qunerve/internal/auth/layout"
	"github.com/qunerve/qunerve/internal/auth/workspace"
)

// realDeploymentFixture creates a real domain (through the production
// workspace package, exactly as `qunerve auth new` would), issues a sidecar
// badge "api" and an operator badge "local", and writes a project bound
// to it with a declared "api" sidecar — enough to exercise status and ctl
// against a genuinely resolvable, auth: required project.
func RealDeploymentFixture(t *testing.T, policy workspace.Policy) (projectDir string) {
	t.Helper()
	domainRoot := filepath.Join(t.TempDir(), "example-security")
	if err := workspace.Create(workspace.CreateOptions{
		Name: "example-security", Root: domainRoot, Policy: policy,
	}); err != nil {
		t.Fatalf("Create domain: %v", err)
	}
	dom, err := workspace.Open(domainRoot)
	if err != nil {
		t.Fatalf("Open domain: %v", err)
	}
	if _, err := workspace.IssueBadges(dom, layout.KindSidecar, []string{"api"}); err != nil {
		t.Fatalf("issue sidecar badge: %v", err)
	}
	if _, err := workspace.IssueBadges(dom, layout.KindOperator, []string{"local"}); err != nil {
		t.Fatalf("issue operator badge: %v", err)
	}

	projectDir = t.TempDir()
	depRoot := filepath.Join(domainRoot, "bundle")
	qunerveYAML := "version: 1\nname: example\nauth: required\nbroker:\n  client_url: tls://127.0.0.1:4222\n"
	if err := os.WriteFile(filepath.Join(projectDir, "qunerve.yaml"), []byte(qunerveYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	authYAML := "version: 1\ndomain: example-security\nroot: " + depRoot + "\n"
	if err := os.WriteFile(filepath.Join(projectDir, "auth.yaml"), []byte(authYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(projectDir, "sidecars"), 0o700); err != nil {
		t.Fatal(err)
	}
	sidecarYAML := "node:\n  id: api\n  ipc_socket_path: .qunerve/run/api.sock\n"
	if err := os.WriteFile(filepath.Join(projectDir, "sidecars", "api.yaml"), []byte(sidecarYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	return projectDir
}

// writeUndeclaredSidecar declares a sidecar with no badge issued for it —
// for tests proving each command scope resolves only the identity it needs.
func WriteUndeclaredSidecar(projectDir, name string) error {
	body := "node:\n  id: " + name + "\n  ipc_socket_path: .qunerve/run/" + name + ".sock\n"
	return os.WriteFile(filepath.Join(projectDir, "sidecars", name+".yaml"), []byte(body), 0o600)
}

// Chdir enters dir for the duration of the test and returns to the previous
// working directory afterwards. Commands resolve the project from the
// working directory, so a test exercising one has to run inside its fixture.
func Chdir(t *testing.T, dir string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) }) //nolint:errcheck // best-effort restore
}

func InsecureProjectFixture(t *testing.T, sidecarName string) string {
	t.Helper()
	return InsecureProjectFixtureWithSocket(t, sidecarName, "")
}

// insecureProjectFixtureWithSocket is insecureProjectFixture with an
// explicit ipc_socket_path. Every process-management test now needs its
// declared socket to actually be bindable — stopInstance/restart always
// verify launch identity through it, with no bypass — so the default
// (empty) case uses shortSocketPath rather than a path under t.TempDir():
// t.TempDir()'s own path already embeds the test's name, which combined
// with a ".qunerve/run/<name>.sock" suffix routinely exceeds macOS's
// sun_path length limit (the same failure mode already worked around in
// test/e2e and sidecar_daemon_test.go's real-broker test).

func InsecureProjectFixtureWithSocket(t *testing.T, sidecarName, socketPath string) string {
	t.Helper()
	dir := t.TempDir()
	qunerveYAML := "version: 1\nname: example\nauth: none\nbroker:\n  client_url: nats://127.0.0.1:4222\n"
	if err := os.WriteFile(filepath.Join(dir, "qunerve.yaml"), []byte(qunerveYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sidecars"), 0o700); err != nil {
		t.Fatal(err)
	}
	if socketPath == "" {
		socketPath = ShortSocketPath(t, sidecarName)
	}
	body := "node:\n  id: " + sidecarName + "\n  ipc_socket_path: " + socketPath + "\n"
	if err := os.WriteFile(filepath.Join(dir, "sidecars", sidecarName+".yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// fakeDaemon builds a tiny shell-script stand-in for the qunerve binary's
// --internal-child behavior, for exercising runSidecarDetached's
// re-exec/PID/log plumbing without a real broker connection. It ignores
// every argument except --name, and on SIGTERM removes its own instance
// directory before exiting — mimicking cmdSidecarStart's deferred
// cliprocess.Deregister — so stop/restart's "wait for deregistration" has
// something real to observe.

func ShortSocketPath(t *testing.T, name string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "qsock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, name+".sock")
}
