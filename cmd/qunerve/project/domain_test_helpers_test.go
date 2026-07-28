package project

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/qunerve/qunerve/internal/security/layout"
	"github.com/qunerve/qunerve/internal/security/workspace"
)

// realDeploymentFixture creates a real domain (through the production
// workspace package, exactly as `security new` would), issues a sidecar
// badge "api" and an operator badge "local", and writes a project bound
// to it with a declared "api" sidecar — enough to exercise status and ctl
// against a genuinely resolvable, security: required project.
func realDeploymentFixture(t *testing.T, policy workspace.Policy) (projectDir string) {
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
	depRoot := filepath.Join(domainRoot, "deployment")
	qunerveYAML := "version: 1\nname: example\nsecurity: required\nbroker:\n  client_url: tls://127.0.0.1:4222\n"
	if err := os.WriteFile(filepath.Join(projectDir, "qunerve.yaml"), []byte(qunerveYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	securityYAML := "version: 1\ndomain: example-security\nroot: " + depRoot + "\n"
	if err := os.WriteFile(filepath.Join(projectDir, "security.yaml"), []byte(securityYAML), 0o600); err != nil {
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
func writeUndeclaredSidecar(projectDir, name string) error {
	body := "node:\n  id: " + name + "\n  ipc_socket_path: .qunerve/run/" + name + ".sock\n"
	return os.WriteFile(filepath.Join(projectDir, "sidecars", name+".yaml"), []byte(body), 0o600)
}
