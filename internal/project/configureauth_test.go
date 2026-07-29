package project

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/auth/workspace"
)

// unboundProjectFixture is an auth: none project with no auth.yaml — the
// state ConfigureAuth transitions out of.
func unboundProjectFixture(t *testing.T) (projectDir string) {
	t.Helper()
	projectDir = t.TempDir()
	writeProjectFiles(t, projectDir, "", "", AuthNone, "nats://127.0.0.1:4222")
	return projectDir
}

func TestConfigureAuthTransitionsAuthNoneToRequired(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	projectDir := unboundProjectFixture(t)

	if err := ConfigureAuth(ConfigureAuthOptions{
		ProjectDir: projectDir, AuthArg: domainRoot, InvocationDir: projectDir,
	}); err != nil {
		t.Fatalf("ConfigureAuth: %v", err)
	}

	qunerveYAML := string(mustReadFile(t, filepath.Join(projectDir, "qunerve.yaml")))
	if !strings.Contains(qunerveYAML, "auth: required") {
		t.Errorf("qunerve.yaml does not declare auth: required:\n%s", qunerveYAML)
	}
	if !strings.Contains(qunerveYAML, "tls://") {
		t.Errorf("qunerve.yaml broker URL was not switched to tls://:\n%s", qunerveYAML)
	}
	if _, err := os.Stat(filepath.Join(projectDir, "auth.yaml")); err != nil {
		t.Errorf("ConfigureAuth did not write auth.yaml: %v", err)
	}

	if _, err := Load(projectDir, BrokerScope(), time.Now()); err != nil {
		t.Errorf("Load after ConfigureAuth: %v", err)
	}
}

func TestConfigureAuthReplacesAnExistingAuthYAML(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	otherDomain := newDomainOnly(t, workspace.DefaultPolicy())

	if err := ConfigureAuth(ConfigureAuthOptions{
		ProjectDir: f.dir, AuthArg: otherDomain, InvocationDir: f.dir,
	}); err != nil {
		t.Fatalf("ConfigureAuth (reconfigure): %v", err)
	}

	authYAML := string(mustReadFile(t, filepath.Join(f.dir, "auth.yaml")))
	if !strings.Contains(authYAML, filepath.Join(otherDomain, "deployment")) {
		t.Errorf("auth.yaml was not replaced with the new root: %s", authYAML)
	}
}

// TestConfigureAuthRerunCompletesAnInterruptedTransition simulates the one
// window ConfigureAuth is not atomic across: qunerve.yaml already flipped
// to auth: required (as if the first write succeeded) with no auth.yaml
// yet (as if the process stopped, or the second write failed, before it
// was written). Load must report this plainly, and rerunning
// ConfigureAuth with the same argument must complete it — the qunerve.yaml
// write becomes a no-op and only auth.yaml is written.
func TestConfigureAuthRerunCompletesAnInterruptedTransition(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	projectDir := unboundProjectFixture(t)

	// Hand-simulate the state after ConfigureAuth's first write succeeded
	// but its second one did not: qunerve.yaml already declares
	// auth: required and tls://, but auth.yaml was never written.
	tlsYAML := "version: 1\nname: example\nauth: required\nbroker:\n  client_url: tls://127.0.0.1:4222\n"
	overwriteFile(t, filepath.Join(projectDir, "qunerve.yaml"), tlsYAML)

	if _, err := Load(projectDir, BrokerScope(), time.Now()); !errors.Is(err, ErrAuthBindingMissing) {
		t.Fatalf("Load on the interrupted state = %v, want ErrAuthBindingMissing", err)
	}

	if err := ConfigureAuth(ConfigureAuthOptions{
		ProjectDir: projectDir, AuthArg: domainRoot, InvocationDir: projectDir,
	}); err != nil {
		t.Fatalf("ConfigureAuth did not complete the interrupted transition: %v", err)
	}
	if _, err := Load(projectDir, BrokerScope(), time.Now()); err != nil {
		t.Errorf("Load after the rerun completed the transition: %v", err)
	}
}

func TestConfigureAuthLeavesAuthYAMLUntouchedOnValidationFailure(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	before := mustReadFile(t, filepath.Join(f.dir, "auth.yaml"))

	badArg := t.TempDir()
	if err := ConfigureAuth(ConfigureAuthOptions{
		ProjectDir: f.dir, AuthArg: badArg, InvocationDir: f.dir,
	}); err == nil {
		t.Fatal("ConfigureAuth accepted a path that is neither a domain nor a deployment root")
	}

	after := mustReadFile(t, filepath.Join(f.dir, "auth.yaml"))
	if string(before) != string(after) {
		t.Errorf("auth.yaml changed after a refused ConfigureAuth:\nbefore: %s\nafter:  %s", before, after)
	}
}
