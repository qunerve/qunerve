package project

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qunerve/qunerve/internal/security/workspace"
)

// Test-only: cmd/qunerve/project's production code may import only
// internal/security/layout and internal/security/badge (checked by `make
// security-import-check`, which walks go list -deps and so ignores
// test-file-only imports — the same property internal/project's own
// fixtures rely on). Building a real domain here is what proves this
// package's commands against artifacts an authority actually issued.

func TestRunRejectsMalformedInvocations(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no subcommand", nil},
		{"unknown subcommand", []string{"sync"}},
		{"new with no name", []string{"new"}},
		{"new with a flag in place of the name", []string{"new", "--security", "x"}},
		{"new with two names", []string{"new", "one", "two"}},
		{"bind with no --security", []string{"bind"}},
		{"bind with an unexpected argument", []string{"bind", "--security", "x", "extra"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := Run(tc.args); err == nil {
				t.Fatalf("Run(%q) succeeded, want an error", tc.args)
			}
		})
	}
}

// Full project-side lifecycle from the CLI entry point: a domain created
// independently, a project created bound to it via `deployment new`
// through Run(), and a second, freshly cloned project bound to the same
// domain via `deployment bind` — exercising the same Run() dispatch a real
// invocation uses, including flag parsing and working-directory handling.
func TestNewAndBindLifecycleThroughRun(t *testing.T) {
	parent := t.TempDir()
	domainRoot := filepath.Join(parent, "example-security")
	if err := workspace.Create(workspace.CreateOptions{
		Name: "example-security", Root: domainRoot, Policy: workspace.DefaultPolicy(),
	}); err != nil {
		t.Fatalf("create domain: %v", err)
	}

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })
	if err := os.Chdir(parent); err != nil {
		t.Fatal(err)
	}

	if err := Run([]string{"new", "example", "--security", "./example-security"}); err != nil {
		t.Fatalf("deployment new: %v", err)
	}
	binding, err := os.ReadFile(filepath.Join(parent, "example", "security.yaml"))
	if err != nil {
		t.Fatalf("read security.yaml: %v", err)
	}
	if !strings.Contains(string(binding), filepath.Join("..", "example-security", "deployment")) {
		t.Errorf("security.yaml root was not rebased onto the project: %s", binding)
	}

	// A second, git-clone-shaped project: qunerve.yaml only, no
	// security.yaml — the state `deployment bind` exists for.
	clone := filepath.Join(parent, "clone")
	if err := os.Mkdir(clone, 0o700); err != nil {
		t.Fatal(err)
	}
	qunerveYAML := "version: 1\nname: clone\nsecurity: required\nbroker:\n  client_url: tls://127.0.0.1:4222\n"
	if err := os.WriteFile(filepath.Join(clone, "qunerve.yaml"), []byte(qunerveYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(clone); err != nil {
		t.Fatal(err)
	}

	if err := Run([]string{"bind", "--security", domainRoot}); err != nil {
		t.Fatalf("deployment bind: %v", err)
	}
	if _, err := os.Stat(filepath.Join(clone, "security.yaml")); err != nil {
		t.Errorf("deployment bind did not write security.yaml: %v", err)
	}

	// Rebinding is refused, not overwritten.
	if err := Run([]string{"bind", "--security", domainRoot}); err == nil {
		t.Fatal("a second deployment bind over an already-bound project succeeded")
	}
}

// deployment new applies --security when it is written after the name, the
// same ordering hazard security new's own test guards against: flag.FlagSet
// stops parsing at the first non-flag token.
func TestNewAppliesSecurityFlagAfterTheName(t *testing.T) {
	parent := t.TempDir()
	domainRoot := filepath.Join(parent, "example-security")
	if err := workspace.Create(workspace.CreateOptions{
		Name: "example-security", Root: domainRoot, Policy: workspace.DefaultPolicy(),
	}); err != nil {
		t.Fatalf("create domain: %v", err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })
	if err := os.Chdir(parent); err != nil {
		t.Fatal(err)
	}

	if err := Run([]string{"new", "example", "--security", domainRoot}); err != nil {
		t.Fatalf("deployment new: %v", err)
	}
	if _, err := os.Stat(filepath.Join(parent, "example", "security.yaml")); err != nil {
		t.Errorf("--security after the name was dropped: %v", err)
	}
}

// TestNewBrokerURLFlagOverridesTheLoopbackDefault proves --broker-url lets
// a project name a broker reached by something other than loopback (e.g. a
// container's service DNS name) — deployment new's own qunerve.yaml
// otherwise always defaults to 127.0.0.1, which cannot be reached at all
// once the broker and the sidecar run in different containers.
func TestNewBrokerURLFlagOverridesTheLoopbackDefault(t *testing.T) {
	parent := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })
	if err := os.Chdir(parent); err != nil {
		t.Fatal(err)
	}

	if err := Run([]string{"new", "example", "--broker-url", "nats://nats:4222"}); err != nil {
		t.Fatalf("deployment new: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(parent, "example", "qunerve.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "nats://nats:4222") {
		t.Fatalf("qunerve.yaml = %s, want it to contain the --broker-url override", got)
	}
}

func TestNewWithNoSecurityCreatesAnUnboundProject(t *testing.T) {
	parent := t.TempDir()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })
	if err := os.Chdir(parent); err != nil {
		t.Fatal(err)
	}

	if err := Run([]string{"new", "example"}); err != nil {
		t.Fatalf("deployment new: %v", err)
	}
	if _, err := os.Stat(filepath.Join(parent, "example", "security.yaml")); err == nil {
		t.Error("deployment new with no --security wrote security.yaml")
	}
	body, err := os.ReadFile(filepath.Join(parent, "example", "qunerve.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "security: none") {
		t.Errorf("qunerve.yaml does not declare security: none:\n%s", body)
	}
}
