package broker

import (
	"context"
	"flag"
	"fmt"
	"os"

	iproject "github.com/qunerve/qunerve/internal/project"

	ibroker "github.com/qunerve/qunerve/internal/broker"
)

const childFlagName = "internal-child"

// cmdStart implements `qunerve broker start` and, via the hidden
// childFlagName branch, the broker child entry point.
func cmdStart(args []string) error {
	fs := flag.NewFlagSet("broker start", flag.ContinueOnError)
	child := fs.Bool(childFlagName, false, "internal: do not set directly")
	launchIdentifier := fs.String("launch-identifier", "", "internal: do not set directly")
	configDigest := fs.String("config-digest", "", "internal: do not set directly")
	deploymentSecurityIdentity := fs.String("deployment-security-identity", "", "internal: do not set directly")
	controlSocket := fs.String("control-socket", "", "internal: do not set directly")
	effectiveConfig := fs.String("effective-config", "", "internal: do not set directly")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve broker start", fs.Arg(0))
	}

	projectDir, err := iproject.DiscoverDir("broker")
	if err != nil {
		return err
	}

	if *child {
		return runChildEntry(childEntryArgs{
			projectDir:                 projectDir,
			effectiveConfigPath:        *effectiveConfig,
			controlSocketPath:          *controlSocket,
			launchIdentifier:           *launchIdentifier,
			configDigest:               *configDigest,
			deploymentSecurityIdentity: *deploymentSecurityIdentity,
		})
	}

	res, err := newLifecycleService().Start(context.Background(), projectDir)
	if err != nil {
		return err
	}
	fmt.Printf("broker started (pid %d)\n", res.PID)
	return nil
}

// childEntryArgs are the CLI-flag form of internal/broker.ChildArgs — the
// hidden entry point's own inputs, packed onto the re-exec'd command line
// by startBroker.
type childEntryArgs struct {
	projectDir                 string
	effectiveConfigPath        string
	controlSocketPath          string
	launchIdentifier           string
	configDigest               string
	deploymentSecurityIdentity string
}

// runChildEntry looks up this process's own RegistrationID (deterministic
// from projectDir, exactly as startBroker computed it before spawning),
// builds ChildArgs, and calls internal/broker.RunChild. Standard
// output/error already point at the broker's own log file — startBroker
// set cmd.Stdout/cmd.Stderr to it before this process was ever exec'd —
// so RunChild's lifecycle diagnostics are written there simply by using
// os.Stdout, without reopening anything.
func runChildEntry(a childEntryArgs) error {
	return ibroker.RunChild(ibroker.ChildArgs{
		RegistrationID:             brokerInstanceID(a.projectDir),
		ProjectRoot:                a.projectDir,
		EffectiveConfigPath:        a.effectiveConfigPath,
		ControlSocketPath:          a.controlSocketPath,
		LaunchIdentifier:           a.launchIdentifier,
		ConfigDigest:               a.configDigest,
		DeploymentSecurityIdentity: a.deploymentSecurityIdentity,
	}, os.Stdout)
}
