package project

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	iproject "github.com/qunerve/qunerve/internal/project"
)

// SidecarUsage is the one-line summary main prints for `qunerve sidecar`.
const SidecarUsage = "usage: qunerve sidecar <new|validate|start|ps|logs|restart|stop|rm> [flags]"

// RunSidecar dispatches a `qunerve sidecar ...` invocation.
func RunSidecar(args []string) error {
	if len(args) == 0 {
		return errors.New(SidecarUsage)
	}
	switch args[0] {
	case "new":
		return cmdSidecarNew(args[1:])
	case "validate":
		return cmdSidecarValidate(args[1:])
	case "start":
		return cmdSidecarStart(args[1:])
	case "ps", "list":
		return cmdSidecarPS(args[1:])
	case "logs":
		return cmdSidecarLogs(args[1:])
	case "restart":
		return cmdSidecarRestart(args[1:])
	case "stop":
		return cmdSidecarStop(args[1:])
	case "rm":
		return cmdSidecarRm(args[1:])
	default:
		return fmt.Errorf("unknown sidecar subcommand %q (expected new, validate, start, ps, logs, restart, stop, or rm)\nRun 'qunerve help sidecar' for usage.", args[0])
	}
}

// discoverProjectDir finds the project this invocation runs inside: the
// current working directory, required to contain qunerve.yaml. Every
// sidecar command runs from inside its project, the same way `deployment
// bind` discovers its project — never from a path argument, and never by
// searching parent directories.
func discoverProjectDir() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("determine working directory: %w", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "qunerve.yaml")); err != nil {
		return "", fmt.Errorf("%s: no qunerve.yaml found; sidecar commands run inside a project", dir)
	}
	return dir, nil
}

// cmdSidecarNew implements `qunerve sidecar new <name>`. It writes only the
// sidecar's project declaration and creates no security material. The
// security domain issues its badge separately through
// `security badge new sidecar <name>`.
func cmdSidecarNew(args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: qunerve sidecar new <name>")
	}
	name := args[0]
	if len(args) != 1 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve sidecar new <name>", args[1])
	}

	projectDir, err := discoverProjectDir()
	if err != nil {
		return err
	}
	sidecarPath, err := iproject.CreateSidecar(projectDir, name)
	if err != nil {
		return err
	}

	fmt.Printf("declared sidecar %q at %s\n", name, sidecarPath)
	fmt.Println()
	fmt.Println("Next, if this project's security is required:")
	fmt.Printf("  cd <security domain> && qunerve security badge new sidecar %s\n", name)
	fmt.Printf("  qunerve sidecar validate %s\n", name)
	return nil
}

// cmdSidecarValidate implements `qunerve sidecar validate <name>`: it
// resolves the sidecar's own declaration and — under security: required —
// its badge through the same SidecarScope loader used by `sidecar start`,
// without starting anything.
func cmdSidecarValidate(args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: qunerve sidecar validate <name>")
	}
	name := args[0]
	if len(args) != 1 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve sidecar validate <name>", args[1])
	}

	projectDir, err := discoverProjectDir()
	if err != nil {
		return err
	}
	// Load's own security: none path resolves nothing beyond the mode
	// gate — by design, nothing security-related is touched — so it never
	// reaches this sidecar's own declaration. LoadSidecarConfig is called
	// unconditionally here so validate actually validates the
	// declaration's own fields (node.id, ipc_socket_path, peering) in
	// either mode, not only under security: required.
	if _, err := iproject.LoadSidecarConfig(projectDir, name); err != nil {
		return err
	}
	if _, err := iproject.Load(projectDir, iproject.SidecarScope(name), time.Now()); err != nil {
		return err
	}
	fmt.Printf("sidecar %q: OK\n", name)
	return nil
}
