package auth

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/qunerve/qunerve/internal/compose/localroot"
)

// Usage is the one-line summary main prints for `qunerve auth`.
const Usage = "usage: qunerve auth <new|init|config|badge|cert|status> [flags]"

const newUsage = "usage: qunerve auth new [name]"
const initUsage = "usage: qunerve auth init"
const configUsage = "usage: qunerve auth config <path>"

// Run dispatches a `qunerve auth ...` invocation.
func Run(args []string) error {
	if len(args) == 0 {
		return errors.New(Usage)
	}
	switch args[0] {
	case "new":
		return cmdNew(args[1:])
	case "init":
		return cmdInit(args[1:])
	case "config":
		return cmdConfig(args[1:])
	case "badge":
		return runBadge(args[1:])
	case "cert":
		return runCert(args[1:])
	case "status":
		return cmdStatus(args[1:])
	default:
		return fmt.Errorf("unknown auth subcommand %q (expected new, init, config, badge, cert, or status)\nRun 'qunerve help auth' for usage.", args[0])
	}
}

// cmdNew implements `qunerve auth new [name]`. The optional name identifies
// the Qunerve child directory it ensures has local auth/, and defaults to
// "qunerve" — the same optional name qunerve new accepts, and for the same
// directory. It exposes no issuance-policy or certificate options: those
// belong in auth/authority.yaml, not CLI flags. It never replaces an existing
// auth/, and never creates project/.
func cmdNew(args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("unexpected argument %q\n%s", args[1], newUsage)
	}
	var name string
	if len(args) == 1 {
		if strings.HasPrefix(args[0], "-") {
			return fmt.Errorf("unexpected flag %q\n%s", args[0], newUsage)
		}
		name = args[0]
	}

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("determine working directory: %w", err)
	}

	if err := localroot.NewAuth(localroot.NewAuthOptions{Name: name, ParentDir: cwd}); err != nil {
		return err
	}

	childName := name
	if childName == "" {
		childName = "qunerve"
	}
	fmt.Printf("created %s/auth\n", childName)
	fmt.Println()
	fmt.Println("Non-default issuance values belong in auth/authority.yaml, not CLI flags.")
	fmt.Println()
	fmt.Println("Next: issue identities from inside the auth directory.")
	fmt.Printf("  cd %s/auth\n", childName)
	fmt.Printf("  qunerve auth badge new sidecar <name>\n")
	return nil
}

// cmdInit implements `qunerve auth init`. It runs from the local Qunerve root
// and creates or completes auth/ there without creating project/ itself.
func cmdInit(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("unexpected argument %q\n%s", args[0], initUsage)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("determine working directory: %w", err)
	}
	if err := localroot.InitializeAuth(localroot.InitializeAuthOptions{RootDir: cwd}); err != nil {
		return err
	}

	fmt.Println("created auth")
	fmt.Println()
	fmt.Println("Next: issue identities from inside the auth directory.")
	fmt.Println("  qunerve auth badge new sidecar <name>")
	return nil
}

// cmdConfig implements `qunerve auth config <path>`. It runs from the
// Qunerve project it configures, takes exactly one path — an auth-domain
// root or a delivered deployment root — and creates no local auth/.
func cmdConfig(args []string) error {
	if len(args) == 0 {
		return errors.New(configUsage)
	}
	if len(args) > 1 {
		return fmt.Errorf("unexpected argument %q\n%s", args[1], configUsage)
	}
	path := args[0]

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("determine working directory: %w", err)
	}

	if err := localroot.ConfigureAuth(localroot.ConfigureAuthOptions{
		ProjectDir: cwd, AuthArg: path, InvocationDir: cwd,
	}); err != nil {
		return err
	}

	fmt.Printf("configured %s to use auth at %s\n", cwd, path)
	fmt.Println()
	fmt.Println("Next:\n  qunerve broker start")
	return nil
}
