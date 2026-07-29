package project

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	iproject "github.com/qunerve/qunerve/internal/project"
)

// Usage is the one-line summary main prints for `qunerve deployment`.
const Usage = "usage: qunerve deployment <new|bind> [flags]"

const newUsage = "usage: qunerve deployment new <name> [--security <path>] [--broker-url <url>]"
const bindUsage = "usage: qunerve deployment bind --security <path>"

// Run dispatches a `qunerve deployment ...` invocation.
func Run(args []string) error {
	if len(args) == 0 {
		return errors.New(Usage)
	}
	switch args[0] {
	case "new":
		return cmdNew(args[1:])
	case "bind":
		return cmdBind(args[1:])
	default:
		return fmt.Errorf("unknown deployment subcommand %q (expected new or bind)\nRun 'qunerve help deployment' for usage.", args[0])
	}
}

// cmdNew implements `qunerve deployment new <name> [--security <path>]`.
//
// --security accepts either a security-domain root containing security.yaml
// or a delivered deployment root containing deployment.yaml. A domain root
// resolves through its deployment/ subtree; a deployment root is used
// directly. Omitting the flag creates a security: none project.
func cmdNew(args []string) error {
	// The name comes first, then flags, for the same reason `security new`
	// requires it: flag.FlagSet stops parsing at the first non-flag token,
	// so accepting them in either order would silently drop a flag written
	// after the name.
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New(newUsage)
	}
	name := args[0]

	fs := flag.NewFlagSet("deployment new", flag.ContinueOnError)
	security := fs.String("security", "", "a security domain root or a delivered deployment/ tree")
	brokerURL := fs.String("broker-url", "", "override broker.client_url (default: loopback, matching the security mode)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\n%s", fs.Arg(0), newUsage)
	}

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("determine working directory: %w", err)
	}
	target, err := filepath.Abs(name)
	if err != nil {
		return fmt.Errorf("resolve project path %s: %w", name, err)
	}

	if err := iproject.New(iproject.NewOptions{
		Name:          name,
		Target:        target,
		SecurityArg:   *security,
		InvocationDir: cwd,
		BrokerURL:     *brokerURL,
	}); err != nil {
		return err
	}

	fmt.Printf("created project %q at %s\n", name, target)
	if *security == "" {
		fmt.Println("  security: none — every start prints an unsecured-deployment warning")
		fmt.Println()
		fmt.Println("This is a real mode, not a degraded one — but turning security on later")
		fmt.Println("means editing qunerve.yaml and running deployment bind, deliberately.")
	} else {
		fmt.Printf("  security: required, bound to %s\n", *security)
	}
	fmt.Println()
	fmt.Printf("Next:\n  cd %s\n  qunerve broker start\n", name)
	return nil
}

// cmdBind implements `qunerve deployment bind --security <path>`. It runs
// inside an existing, unbound project — the shape of a fresh clone — and
// writes only security.yaml.
func cmdBind(args []string) error {
	fs := flag.NewFlagSet("deployment bind", flag.ContinueOnError)
	security := fs.String("security", "", "a security domain root or a delivered deployment/ tree (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\n%s", fs.Arg(0), bindUsage)
	}
	if *security == "" {
		return errors.New(bindUsage)
	}

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("determine working directory: %w", err)
	}

	if err := iproject.Bind(iproject.BindOptions{
		ProjectDir:    cwd,
		SecurityArg:   *security,
		InvocationDir: cwd,
	}); err != nil {
		return err
	}

	fmt.Printf("bound %s to %s\n", cwd, *security)
	fmt.Println()
	fmt.Println("Next:\n  qunerve broker start")
	return nil
}
