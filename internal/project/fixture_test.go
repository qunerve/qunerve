package project

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/qunerve/qunerve/internal/security/layout"
	"github.com/qunerve/qunerve/internal/security/workspace"
)

// projectFixture is a real domain (created through the production workspace
// package, exactly as `security new` would) plus a hand-assembled project
// pointing at it. Building fixtures this way — rather than importing
// workspace from production code — is what proves this package's own
// checks against artifacts an authority actually issued, while the
// import-graph check confirms workspace never reaches the production build.
type projectFixture struct {
	dir    string // project root
	domain string // domain root (only used to reissue/tamper for tests)
}

// newProjectFixture creates a domain with policy, issues a badge for one
// sidecar named "api" and one operator named "local", and writes a project
// bound to that domain with client authentication required and a tls://
// broker URL.
func newProjectFixture(t *testing.T, policy workspace.Policy) projectFixture {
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

	projectDir := t.TempDir()
	depRoot := filepath.Join(domainRoot, "deployment")
	writeProjectFiles(t, projectDir, depRoot, "example-security", SecurityRequired, "tls://127.0.0.1:4222")
	writeSidecar(t, projectDir, "api")

	return projectFixture{dir: projectDir, domain: domainRoot}
}

// depRoot is the domain's deployment/ subtree, the value a real
// `deployment bind` would have resolved and stored.
func (f projectFixture) depRoot() string {
	return filepath.Join(f.domain, "deployment")
}

// newDomainOnly creates a real domain — via the same production workspace
// package a real `security new` would use — and nothing else: no project,
// no badges. It is what `deployment new` and `deployment bind` see before
// either has ever run, which newProjectFixture's pre-built project does
// not exercise.
func newDomainOnly(t *testing.T, policy workspace.Policy) (domainRoot string) {
	t.Helper()
	domainRoot = filepath.Join(t.TempDir(), "example-security")
	if err := workspace.Create(workspace.CreateOptions{
		Name: "example-security", Root: domainRoot, Policy: policy,
	}); err != nil {
		t.Fatalf("Create domain: %v", err)
	}
	return domainRoot
}

func writeProjectFiles(t *testing.T, projectDir, root, domainName string, mode SecurityMode, clientURL string) {
	t.Helper()
	qunerveYAML := "version: 1\nname: example\nsecurity: " + string(mode) + "\nbroker:\n  client_url: " + clientURL + "\n"
	if err := os.WriteFile(filepath.Join(projectDir, "qunerve.yaml"), []byte(qunerveYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(projectDir, "sidecars"), 0o700); err != nil {
		t.Fatal(err)
	}
	if mode == SecurityRequired {
		securityYAML := "version: 1\ndomain: " + domainName + "\nroot: " + root + "\n"
		if err := os.WriteFile(filepath.Join(projectDir, "security.yaml"), []byte(securityYAML), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func writeSidecar(t *testing.T, projectDir, name string) {
	t.Helper()
	body := "node:\n  id: " + name + "\n  ipc_socket_path: .qunerve/run/" + name + ".sock\n"
	if err := os.WriteFile(filepath.Join(projectDir, "sidecars", name+".yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func overwriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}
