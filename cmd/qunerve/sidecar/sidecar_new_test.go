package sidecar

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qunerve/qunerve/internal/clitest"
)

func TestCmdSidecarNewDeclaresSidecar(t *testing.T) {
	dir := clitest.InsecureProjectFixture(t, "existing")
	chdir(t, dir)

	if err := cmdSidecarNew([]string{"api"}); err != nil {
		t.Fatalf("cmdSidecarNew: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "sidecars", "api.yaml"))
	if err != nil {
		t.Fatalf("sidecar declaration was not written: %v", err)
	}
	if !strings.Contains(string(body), "id: api") {
		t.Errorf("declaration does not name the sidecar: %s", body)
	}
}

func TestCmdSidecarNewRefusesToOverwrite(t *testing.T) {
	dir := clitest.InsecureProjectFixture(t, "api")
	chdir(t, dir)

	if err := cmdSidecarNew([]string{"api"}); err == nil {
		t.Fatal("cmdSidecarNew overwrote an existing declaration")
	}
}

func TestCmdSidecarNewRequiresAProject(t *testing.T) {
	chdir(t, t.TempDir())

	if err := cmdSidecarNew([]string{"api"}); err == nil {
		t.Fatal("cmdSidecarNew ran outside a project")
	}
}

func TestCmdSidecarValidateChecksTheDeclaration(t *testing.T) {
	dir := clitest.InsecureProjectFixture(t, "api")
	chdir(t, dir)

	if err := cmdSidecarValidate([]string{"api"}); err != nil {
		t.Fatalf("cmdSidecarValidate: %v", err)
	}
}

// Load's own auth: none path resolves nothing beyond the mode gate —
// by design, nothing security-related is touched — so it never reaches a
// sidecar's own declaration. cmdSidecarValidate must still catch a
// corrupted declaration itself in that mode, not only under
// auth: required.
func TestCmdSidecarValidateCatchesBadDeclarationUnderSecurityNone(t *testing.T) {
	dir := clitest.InsecureProjectFixture(t, "api")
	if err := os.WriteFile(filepath.Join(dir, "sidecars", "api.yaml"),
		[]byte("node:\n  id: wrong\n  ipc_socket_path: x.sock\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	chdir(t, dir)

	if err := cmdSidecarValidate([]string{"api"}); err == nil {
		t.Fatal("cmdSidecarValidate accepted a corrupted declaration under auth: none")
	}
}

func TestCmdSidecarValidateRejectsUndeclaredSidecar(t *testing.T) {
	dir := clitest.InsecureProjectFixture(t, "api")
	chdir(t, dir)

	if err := cmdSidecarValidate([]string{"worker"}); err == nil {
		t.Fatal("cmdSidecarValidate accepted an undeclared sidecar")
	}
}

func TestCmdSidecarStartForegroundFailsFastOnUndeclaredSidecar(t *testing.T) {
	dir := clitest.InsecureProjectFixture(t, "api")
	chdir(t, dir)

	if err := cmdSidecarStart([]string{"does-not-exist"}); err == nil {
		t.Fatal("cmdSidecarStart accepted an undeclared sidecar")
	}
}

// The real, foreground, end-to-end proof that sidecar start actually
// connects to a broker and serves — not merely that resolution succeeds —
// lives in TestCmdSidecarStartConnectsToRealBroker (sidecar_daemon_test.go),
// which drives runSidecarDaemon directly against a real NATS test server
// and confirms the IPC socket binds, mirroring how internal/compose's own
// tests are the ones that prove RuntimeConfig produces a working
// connection; cmd/qunerve/sidecar's job is proving correct resolution and
// dispatch, not re-proving compose.NewRuntime's own connectivity.
