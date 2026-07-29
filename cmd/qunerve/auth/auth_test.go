package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qunerve/qunerve/internal/auth/layout"
	"github.com/qunerve/qunerve/internal/auth/workspace"
	iproject "github.com/qunerve/qunerve/internal/project"
)

// chdir changes the working directory to dir for the duration of the test.
func chdir(t *testing.T, dir string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })
}

// newAuthDomain creates a fresh application directory named base, runs
// `qunerve auth new` from it (the real CLI entry point, exactly as an
// operator would), and returns both the application directory and the
// generated auth/ directory. The domain name is always "<base>-auth",
// derived from the application directory's own name — auth new accepts no
// domain-name argument.
func newAuthDomain(t *testing.T, base string) (appDir, authDir string) {
	t.Helper()
	parent := t.TempDir()
	appDir = filepath.Join(parent, base)
	if err := os.Mkdir(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	chdir(t, appDir)
	if err := Run([]string{"new"}); err != nil {
		t.Fatalf("auth new: %v", err)
	}
	return appDir, filepath.Join(appDir, "qunerve", "auth")
}

func TestNewDefaultsToLoopbackAndPeeringIdentities(t *testing.T) {
	_, authDir := newAuthDomain(t, "example")

	dom, err := workspace.Open(authDir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if dom.Policy != workspace.DefaultPolicy() {
		t.Errorf("policy = %+v, want the default %+v", dom.Policy, workspace.DefaultPolicy())
	}
	if dom.Name != "example-auth" {
		t.Errorf("Name = %q, want example-auth (derived from the application directory)", dom.Name)
	}
}

func TestNewWithAnExplicitQunerveDirectoryName(t *testing.T) {
	parent := t.TempDir()
	appDir := filepath.Join(parent, "example")
	if err := os.Mkdir(appDir, 0o755); err != nil {
		t.Fatal(err)
	}
	chdir(t, appDir)

	if err := Run([]string{"new", "infrastructure"}); err != nil {
		t.Fatalf("auth new infrastructure: %v", err)
	}
	if _, err := workspace.Open(filepath.Join(appDir, "infrastructure", "auth")); err != nil {
		t.Errorf("expected auth/ under the named child directory: %v", err)
	}
	if _, err := os.Stat(filepath.Join(appDir, "qunerve")); err == nil {
		t.Error("auth new also created the default-named child")
	}
}

func TestAuthInitCreatesLocalAuthInTheCurrentQunerveDirectory(t *testing.T) {
	parent := t.TempDir()
	appDir := filepath.Join(parent, "example")
	root := filepath.Join(appDir, "qunerve")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	chdir(t, root)

	if err := Run([]string{"init"}); err != nil {
		t.Fatalf("auth init: %v", err)
	}
	if _, err := workspace.Open(filepath.Join(root, "auth")); err != nil {
		t.Fatalf("open auth created by CLI: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "project")); err == nil {
		t.Error("auth init created project/")
	}
}

func TestAuthInitRejectsArguments(t *testing.T) {
	root := t.TempDir()
	chdir(t, root)
	for _, args := range [][]string{{"init", "name"}, {"init", "--flag"}} {
		if err := Run(args); err == nil {
			t.Errorf("Run(%q) succeeded, want an error", args)
		}
	}
}

func TestNewRejectsMalformedInvocations(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"flag in place of the name", []string{"new", "--client-auth-required"}},
		{"two names", []string{"new", "one", "two"}},
		{"invalid name", []string{"new", "bad name"}},
		{"unknown subcommand", []string{"sync"}},
		{"no subcommand", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			chdir(t, dir)
			if err := Run(tc.args); err == nil {
				t.Fatalf("Run(%q) succeeded, want an error", tc.args)
			}
		})
	}
}

// A domain is never created over an existing one: silently replacing an
// authority would invalidate every badge already issued from it.
func TestNewRefusesAnExistingDomain(t *testing.T) {
	appDir, _ := newAuthDomain(t, "example")
	chdir(t, appDir)

	if err := Run([]string{"new"}); err == nil {
		t.Fatal("auth new ran again over an already-generated auth/")
	}

	// The original domain is still intact and openable.
	if _, err := workspace.Open(filepath.Join(appDir, "qunerve", "auth")); err != nil {
		t.Errorf("refused create damaged the existing domain: %v", err)
	}
}

// TestConfigPointsAnUnboundProjectAtDeliveredAuthThroughRun is the
// CLI-level regression for `qunerve auth config <path>`: run from inside
// an auth: none project, it must point the project at a real, delivered
// domain (built through workspace.Create exactly as `auth new` itself
// uses) without creating any local auth/ of its own.
func TestConfigPointsAnUnboundProjectAtDeliveredAuthThroughRun(t *testing.T) {
	domainRoot := filepath.Join(t.TempDir(), "example-auth")
	if err := workspace.Create(workspace.CreateOptions{
		Name: "example-auth", Root: domainRoot, Policy: workspace.DefaultPolicy(),
	}); err != nil {
		t.Fatalf("workspace.Create: %v", err)
	}

	projectDir := t.TempDir()
	if err := iproject.New(iproject.NewOptions{
		Name: "example", Target: filepath.Join(projectDir, "project"), InvocationDir: projectDir,
	}); err != nil {
		t.Fatalf("iproject.New: %v", err)
	}
	chdir(t, filepath.Join(projectDir, "project"))

	if err := Run([]string{"config", domainRoot}); err != nil {
		t.Fatalf("auth config: %v", err)
	}

	if _, err := os.Stat("auth.yaml"); err != nil {
		t.Errorf("expected auth.yaml to exist: %v", err)
	}
	if _, err := os.Stat("auth"); err == nil {
		t.Error("auth config created a local auth/, which it must never do")
	}
	body, err := os.ReadFile("qunerve.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "auth: required") {
		t.Errorf("qunerve.yaml does not declare auth: required after auth config:\n%s", body)
	}
}

// Full domain-side lifecycle from the CLI entry point: create, issue a
// batch, reissue the certificate, reissue a badge, and read status —
// exercising the same Run() dispatch a real invocation uses.
func TestDomainLifecycleThroughRun(t *testing.T) {
	_, authDir := newAuthDomain(t, "example")
	chdir(t, authDir)

	if err := Run([]string{"badge", "new", "sidecar", "api", "worker"}); err != nil {
		t.Fatalf("badge new: %v", err)
	}
	if err := Run([]string{"badge", "new", "operator", "local"}); err != nil {
		t.Fatalf("badge new operator: %v", err)
	}
	if err := Run([]string{"cert", "reissue"}); err != nil {
		t.Fatalf("cert reissue: %v", err)
	}
	if err := Run([]string{"badge", "reissue", "sidecar", "api"}); err != nil {
		t.Fatalf("badge reissue: %v", err)
	}
	if err := Run([]string{"status"}); err != nil {
		t.Fatalf("status: %v", err)
	}
	if err := Run([]string{"badge", "reissue", "sidecar", "ghost"}); err == nil {
		t.Fatal("reissuing a nonexistent badge succeeded")
	}
}

// auth status must never fail merely because a writing command would
// refuse — a policy mismatch is exactly the case it exists to explain.
func TestStatusReportsRatherThanFailsOnPolicyMismatch(t *testing.T) {
	_, authDir := newAuthDomain(t, "example")

	configYAML := filepath.Join(authDir, "config.yaml")
	data, err := os.ReadFile(configYAML)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(data), "client_auth_required: false", "client_auth_required: true", 1)
	if err := os.WriteFile(configYAML, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}

	chdir(t, authDir)

	if err := Run([]string{"status"}); err != nil {
		t.Fatalf("status failed on a policy mismatch instead of reporting it: %v", err)
	}
	// A writing command must still refuse.
	if err := Run([]string{"badge", "new", "sidecar", "api"}); err == nil {
		t.Fatal("badge new succeeded despite the policy mismatch")
	}
}

// The deadlock this correction closes, exercised through the real CLI
// dispatch rather than the workspace package directly: `qunerve auth cert
// reissue` must repair a domain whose broker keypair and its previous/
// backup are both invalid, even though every other writing command (and the
// conservative recovery they share) refuses to touch it.
func TestCertReissueRepairsAnUnrepairableKeypairThroughRun(t *testing.T) {
	_, authDir := newAuthDomain(t, "example")
	chdir(t, authDir)

	dep := layout.NewDomain(authDir).Deployment()
	kp := dep.BrokerKeypair()
	prev := dep.BrokerKeypairPrevious()

	// Corrupt the live keypair and give it an equally corrupt previous/ —
	// the state no writing command's conservative recovery can get past.
	for _, path := range []string{kp.Cert(), kp.Key()} {
		if err := os.WriteFile(path, []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(prev.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{prev.Cert(), prev.Key()} {
		if err := os.WriteFile(path, []byte("also not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Confirm badge new — an ordinary writing command — is blocked by this
	// state, establishing that the domain really is stuck without the fix.
	if err := Run([]string{"badge", "new", "sidecar", "api"}); err == nil {
		t.Fatal("test setup: badge new succeeded despite a fully corrupted broker keypair")
	}

	if err := Run([]string{"cert", "reissue"}); err != nil {
		t.Fatalf("cert reissue did not repair the domain: %v", err)
	}

	if _, err := os.Stat(prev.Dir()); err == nil {
		t.Error("keypair.previous/ was left behind after repair")
	}
	if _, err := os.Stat(dep.BrokerKeypairStaged().Dir()); err == nil {
		t.Error("keypair.staged/ was left behind after repair")
	}

	// The domain is fully usable again, through the normal conservative path
	// every other command takes.
	if err := Run([]string{"badge", "new", "sidecar", "api"}); err != nil {
		t.Fatalf("badge new still failed after cert reissue repaired the domain: %v", err)
	}
}
