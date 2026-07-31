package main

import (
	"fmt"
	"io"

	"github.com/qunerve/qunerve/cmd/qunerve/auth"
	"github.com/qunerve/qunerve/cmd/qunerve/broker"
	"github.com/qunerve/qunerve/cmd/qunerve/ctl"
	"github.com/qunerve/qunerve/cmd/qunerve/setup"
	"github.com/qunerve/qunerve/cmd/qunerve/sidecar"
	"github.com/qunerve/qunerve/cmd/qunerve/status"
)

// rootUsageHint is appended to an unrecognized top-level command — the
// only case where the nearest valid parent is the root itself, rather
// than some family's own scoped help.
const rootUsageHint = "Run 'qunerve --help' for usage."

const rootHelpText = `Qunerve is a lightweight runtime that connects, coordinates, and governs distributed applications.

Usage:
  qunerve <command> [flags]
  qunerve help <command>

Commands:
  new          Ensure the named Qunerve directory has project/
  init         Initialize the immediate current directory as a Qunerve directory
  auth         Create and manage local auth
  sidecar      Declare and manage local sidecar processes
  broker       Manage the project's embedded NATS broker
  ctl          Validate and inspect an operator identity
  status       Inspect project auth resolution
  version      Print version and build information

Global options:
  -h, --help   Show help
      --version

Run 'qunerve help <command>' for command-specific help.
`

// versionHelpText is "version" own scoped help — the command's purpose
// and usage forms, not the resolved build identity itself. "qunerve
// version" and "qunerve --version" print the identity; "qunerve help
// version", "qunerve version -h", and "qunerve version --help" print
// this instead, exactly like every other dispatch level's scoped help.
const versionHelpText = `Print version and build information.

Usage:
  qunerve version
  qunerve --version
`

// printRootHelp writes the root help text to w.
func printRootHelp(w io.Writer) {
	fmt.Fprint(w, rootHelpText)
}

// unknownTopLevelCommand is the one error both operational dispatch
// (run's own default case) and help routing (routeHelp's own default
// case) return for an unrecognized first argument, so the two paths can
// never drift into different wording for what is the same failure.
func unknownTopLevelCommand(got string) error {
	return fmt.Errorf("unknown subcommand %q (expected new, init, auth, sidecar, broker, ctl, status, or version)\n%s",
		got, rootUsageHint)
}

// isHelpToken reports whether s is exactly a global help token.
func isHelpToken(s string) bool {
	return s == "-h" || s == "--help"
}

// extractHelpToken scans args for the first exact -h/--help token — a
// globally reserved token, never treated as a command argument or a flag
// value, no matter what leaf command it would otherwise be parsed
// against. It returns args with that token removed, preserving the order
// of everything else, and whether one was found.
func extractHelpToken(args []string) (rest []string, found bool) {
	for i, a := range args {
		if isHelpToken(a) {
			rest = make([]string, 0, len(args)-1)
			rest = append(rest, args[:i]...)
			rest = append(rest, args[i+1:]...)
			return rest, true
		}
	}
	return args, false
}

// routeHelp writes scoped help for path — a command path with any
// -h/--help token already removed — to w. path's first element names the
// owning family; everything after it is handed to that family's own Help
// function, which owns its own dispatch tree and constructs its own
// nearest-valid-parent error for a path it does not recognize. An empty
// path prints root help, and an unrecognized first element is the one
// case routeHelp itself resolves, since no family owns it.
func routeHelp(w io.Writer, path []string) error {
	if len(path) == 0 {
		printRootHelp(w)
		return nil
	}
	switch path[0] {
	case "new":
		return setup.NewHelp(w)
	case "init":
		return setup.InitHelp(w)
	case "auth":
		return auth.Help(w, path[1:])
	case "sidecar":
		return sidecar.Help(w, path[1:])
	case "ctl":
		return ctl.Help(w, path[1:])
	case "status":
		return status.Help(w, path[1:])
	case "broker":
		return broker.Help(w, path[1:])
	case "version":
		fmt.Fprint(w, versionHelpText)
		return nil
	default:
		return unknownTopLevelCommand(path[0])
	}
}
