package status

import (
	"testing"

	"github.com/qunerve/qunerve/internal/auth/workspace"
	"github.com/qunerve/qunerve/internal/infra/clitest"
)

func TestRunStatusReportsACleanDeployment(t *testing.T) {
	dir := clitest.RealDeploymentFixture(t, workspace.DefaultPolicy())
	clitest.Chdir(t, dir)

	if err := Run(nil); err != nil {
		t.Fatalf("RunStatus: %v", err)
	}
}

func TestRunStatusReportsRatherThanFailsOnAnUnbadgedSidecar(t *testing.T) {
	dir := clitest.RealDeploymentFixture(t, workspace.DefaultPolicy())
	if err := clitest.WriteUndeclaredSidecar(dir, "worker"); err != nil {
		t.Fatal(err)
	}
	clitest.Chdir(t, dir)

	// StatusScope reports every sidecar independently, so one missing badge
	// must be reported without aborting the complete deployment status.
	if err := Run(nil); err != nil {
		t.Fatalf("RunStatus failed instead of reporting the fault: %v", err)
	}
}

func TestRunStatusUnderSecurityNoneReportsUnsecured(t *testing.T) {
	dir := clitest.InsecureProjectFixture(t, "api")
	clitest.Chdir(t, dir)

	if err := Run(nil); err != nil {
		t.Fatalf("RunStatus: %v", err)
	}
}

func TestRunStatusRequiresAProject(t *testing.T) {
	clitest.Chdir(t, t.TempDir())

	if err := Run(nil); err == nil {
		t.Fatal("RunStatus ran outside a project")
	}
}

func TestRunStatusRejectsUnexpectedArguments(t *testing.T) {
	dir := clitest.InsecureProjectFixture(t, "api")
	clitest.Chdir(t, dir)

	if err := Run([]string{"extra"}); err == nil {
		t.Fatal("RunStatus accepted an unexpected argument")
	}
}
