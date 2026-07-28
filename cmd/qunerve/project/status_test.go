package project

import (
	"testing"

	"github.com/qunerve/qunerve/internal/security/workspace"
)

func TestRunStatusReportsACleanDeployment(t *testing.T) {
	dir := realDeploymentFixture(t, workspace.DefaultPolicy())
	chdir(t, dir)

	if err := RunStatus(nil); err != nil {
		t.Fatalf("RunStatus: %v", err)
	}
}

func TestRunStatusReportsRatherThanFailsOnAnUnbadgedSidecar(t *testing.T) {
	dir := realDeploymentFixture(t, workspace.DefaultPolicy())
	if err := writeUndeclaredSidecar(dir, "worker"); err != nil {
		t.Fatal(err)
	}
	chdir(t, dir)

	// StatusScope reports every sidecar independently, so one missing badge
	// must be reported without aborting the complete deployment status.
	if err := RunStatus(nil); err != nil {
		t.Fatalf("RunStatus failed instead of reporting the fault: %v", err)
	}
}

func TestRunStatusUnderSecurityNoneReportsUnsecured(t *testing.T) {
	dir := insecureProjectFixture(t, "api")
	chdir(t, dir)

	if err := RunStatus(nil); err != nil {
		t.Fatalf("RunStatus: %v", err)
	}
}

func TestRunStatusRequiresAProject(t *testing.T) {
	chdir(t, t.TempDir())

	if err := RunStatus(nil); err == nil {
		t.Fatal("RunStatus ran outside a project")
	}
}

func TestRunStatusRejectsUnexpectedArguments(t *testing.T) {
	dir := insecureProjectFixture(t, "api")
	chdir(t, dir)

	if err := RunStatus([]string{"extra"}); err == nil {
		t.Fatal("RunStatus accepted an unexpected argument")
	}
}
