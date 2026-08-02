package ctl

import (
	"testing"

	"github.com/qunerve/qunerve/internal/auth/workspace"
	"github.com/qunerve/qunerve/internal/infra/clitest"
)

func TestCmdCtlValidateResolvesTheOperatorBadge(t *testing.T) {
	dir := clitest.RealDeploymentFixture(t, workspace.DefaultPolicy())
	clitest.Chdir(t, dir)

	if err := Run([]string{"local", "validate"}); err != nil {
		t.Fatalf("RunCtl validate: %v", err)
	}
}

func TestCmdCtlValidateRejectsUnknownOperator(t *testing.T) {
	dir := clitest.RealDeploymentFixture(t, workspace.DefaultPolicy())
	clitest.Chdir(t, dir)

	if err := Run([]string{"nonexistent", "validate"}); err == nil {
		t.Fatal("RunCtl validate accepted an operator with no issued badge")
	}
}

// Ctl resolves only the named operator, so an undeclared or unbadged sidecar
// must never block operator validation.
func TestCmdCtlValidateIsUnaffectedByAnUnbadgedSidecar(t *testing.T) {
	dir := clitest.RealDeploymentFixture(t, workspace.DefaultPolicy())
	// A second sidecar declared with no badge issued for it.
	if err := clitest.WriteUndeclaredSidecar(dir, "worker"); err != nil {
		t.Fatal(err)
	}
	clitest.Chdir(t, dir)

	if err := Run([]string{"local", "validate"}); err != nil {
		t.Fatalf("an unbadged sidecar blocked ctl: %v", err)
	}
}

func TestCmdCtlStatusReportsDeploymentAndBroker(t *testing.T) {
	dir := clitest.RealDeploymentFixture(t, workspace.DefaultPolicy())
	clitest.Chdir(t, dir)

	if err := Run([]string{"local", "status"}); err != nil {
		t.Fatalf("RunCtl status: %v", err)
	}
}

func TestRunCtlRejectsMalformedInvocations(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no args", nil},
		{"name only", []string{"local"}},
		{"unknown verb", []string{"local", "bogus"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := Run(tc.args); err == nil {
				t.Fatalf("Run(%v) = nil, want an error", tc.args)
			}
		})
	}
}
