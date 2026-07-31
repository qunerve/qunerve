package main

import (
	"fmt"
	"io"
	"os"

	"github.com/qunerve/qunerve/cmd/qunerve/auth"
	"github.com/qunerve/qunerve/cmd/qunerve/broker"
	"github.com/qunerve/qunerve/cmd/qunerve/ctl"
	"github.com/qunerve/qunerve/cmd/qunerve/setup"
	"github.com/qunerve/qunerve/cmd/qunerve/sidecar"
	"github.com/qunerve/qunerve/cmd/qunerve/status"
)

// Injected at build time via -ldflags (see Makefile). Resolved against
// the process's own embedded build information by currentBuildMetadata
// (buildinfo.go) whenever these still hold their unbuilt placeholder
// values, so a plain `go build`/`go install` still identifies itself
// usefully.
var (
	version = "dev"
	commit  = "none"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "qunerve:", err)
		os.Exit(1)
	}
}

// run is the root command dispatcher. stdout is an explicit parameter —
// not a direct write to os.Stdout — so tests can capture root-owned help
// and version output without replacing process-wide state; main passes
// os.Stdout.
//
// A help request (no arguments, help, -h, --help, or a -h/--help token
// found anywhere in a public command invocation) is successful control
// flow: it never reaches operational dispatch, positional validation,
// filesystem discovery, or flag.FlagSet parsing for the family it names,
// and it never returns an error.
func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		printRootHelp(stdout)
		return nil
	}

	switch args[0] {
	case "help":
		// Any -h/--help token appearing in the help path itself is
		// stripped rather than treated as a literal, unrecognized path
		// segment — "help --help" degenerates to plain "help", not an
		// "unknown subcommand" error, matching -h/--help's status as a
		// globally reserved token that is never a command argument.
		path, _ := extractHelpToken(args[1:])
		return routeHelp(stdout, path)
	case "-h", "--help":
		printRootHelp(stdout)
		return nil
	case "--version":
		renderVersion(stdout, currentBuildMetadata())
		return nil
	}

	family := args[0]
	// Exact -h and --help tokens are recognized anywhere in a public
	// command invocation, not merely as the very next argument, so
	// name-first commands (ctl) and flag-parsed commands behave
	// consistently: `qunerve broker start --help` and `qunerve sidecar
	// logs mypayment -f -h` must both produce scoped help rather than
	// reaching that leaf handler's own flag.FlagSet.Parse, whose
	// automatic -h diagnostics would otherwise leak inconsistent text to
	// stderr.
	if rest, found := extractHelpToken(args[1:]); found {
		return routeHelp(stdout, append([]string{family}, rest...))
	}

	switch family {
	case "new":
		return setup.RunNew(args[1:])
	case "init":
		return setup.RunInit(args[1:])
	case "auth":
		return auth.Run(args[1:])
	case "sidecar":
		return sidecar.Run(args[1:])
	case "broker":
		return broker.Run(args[1:])
	case "ctl":
		return ctl.Run(args[1:])
	case "status":
		return status.Run(args[1:])
	case "version":
		renderVersion(stdout, currentBuildMetadata())
		return nil
	default:
		return unknownTopLevelCommand(family)
	}
}
