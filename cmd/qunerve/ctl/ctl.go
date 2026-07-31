package ctl

import (
	"errors"
	"fmt"
	"strings"
	"time"

	iproject "github.com/qunerve/qunerve/internal/project"
)

// CtlUsage is the one-line summary main prints for `qunerve ctl`.
const CtlUsage = "usage: qunerve ctl <name> <validate|status>"

// RunCtl dispatches a `qunerve ctl <name> ...` invocation. The named operator
// is resolved through OperatorScope(name) from inside the current project,
// never from a standalone badge path and never with access to another
// operator's badge.
//
// Ctl currently provides identity validation and status only. Named-context
// storage and live control-plane mutations require an operator NATS client and
// are intentionally outside this command's current surface.
func Run(args []string) error {
	if len(args) < 2 || strings.HasPrefix(args[0], "-") {
		return errors.New(CtlUsage)
	}
	name := args[0]
	switch args[1] {
	case "validate":
		return cmdCtlValidate(name, args[2:])
	case "status":
		return cmdCtlStatus(name, args[2:])
	default:
		return fmt.Errorf("unknown ctl subcommand %q (expected validate or status)\nRun 'qunerve help ctl' for usage.", args[1])
	}
}

func cmdCtlValidate(name string, args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("unexpected argument %q\n%s", args[0], CtlUsage)
	}
	projectDir, err := iproject.DiscoverDir("ctl")
	if err != nil {
		return err
	}
	if _, err := iproject.Load(projectDir, iproject.OperatorScope(name), time.Now()); err != nil {
		return err
	}
	fmt.Printf("operator %q: OK\n", name)
	return nil
}

// cmdCtlStatus reports the selected operator's own resolution — the
// deployment it names, the broker it would reach, and confirmation the
// operator badge itself verified — never a credential, a private key, a
// badge payload, or a JWT body.
func cmdCtlStatus(name string, args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("unexpected argument %q\n%s", args[0], CtlUsage)
	}
	projectDir, err := iproject.DiscoverDir("ctl")
	if err != nil {
		return err
	}
	resolved, err := iproject.Load(projectDir, iproject.OperatorScope(name), time.Now())
	if err != nil {
		return err
	}

	fmt.Printf("deployment: %s\n", resolved.Deployment.Name)
	if resolved.Insecure {
		fmt.Println("auth: none — this deployment runs unsecured")
		return nil
	}
	fmt.Printf("operator: %s\n", name)
	fmt.Printf("broker: %s\n", resolved.Deployment.Broker.ClientURL)
	fmt.Println("operator badge: verified, unexpired")
	return nil
}
