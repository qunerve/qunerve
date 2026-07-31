package sidecar

import (
	"fmt"
	"io"
)

const sidecarHelpText = `Declare and manage local sidecar processes.

Usage:
  qunerve sidecar new <name>
  qunerve sidecar validate <name>
  qunerve sidecar start <name> [--detach]
  qunerve sidecar ps
  qunerve sidecar logs [-f] <instance>
  qunerve sidecar restart <instance>
  qunerve sidecar stop [--force] <instance>
  qunerve sidecar rm <instance>

Run 'qunerve help sidecar <command>' for command-specific help.
`

const sidecarNewHelpText = `Declare a new sidecar in the current project.

Usage:
  qunerve sidecar new <name>

Must run from inside a project directory. Writes only the sidecar's
project declaration; issue its badge separately with
'qunerve auth badge new sidecar <name>'.
`

const sidecarValidateHelpText = `Validate a declared sidecar's configuration and, if required, its badge.

Usage:
  qunerve sidecar validate <name>

Must run from inside a project directory. Starts nothing.
`

const sidecarStartHelpText = `Start a declared sidecar.

Usage:
  qunerve sidecar start <name> [--detach]

Must run from inside a project directory.

Options:
  --detach, -d   run in the background and return immediately
  --name <id>    instance id for --detach (defaults to the sidecar name)

Example:
  qunerve sidecar start payment --detach
`

const sidecarPSHelpText = `List tracked sidecar instances.

Usage:
  qunerve sidecar ps
  qunerve sidecar list

'list' is an alias for 'ps'.
`

const sidecarLogsHelpText = `Print a tracked instance's log.

Usage:
  qunerve sidecar logs [-f] <instance>

Options:
  -f   follow the log as new lines are written
`

const sidecarRestartHelpText = `Restart a tracked sidecar instance.

Usage:
  qunerve sidecar restart <instance>
`

const sidecarStopHelpText = `Stop a tracked sidecar instance.

Usage:
  qunerve sidecar stop [--force] <instance>

Options:
  --force   escalate to SIGKILL if the instance does not stop within the timeout
`

const sidecarRmHelpText = `Remove a stopped instance's tracked state.

Usage:
  qunerve sidecar rm <instance>

Refuses on a live instance rather than orphaning a still-running
process's tracked state.
`

func Help(w io.Writer, path []string) error {
	if len(path) == 0 {
		fmt.Fprint(w, sidecarHelpText)
		return nil
	}
	switch path[0] {
	case "new":
		fmt.Fprint(w, sidecarNewHelpText)
	case "validate":
		fmt.Fprint(w, sidecarValidateHelpText)
	case "start":
		fmt.Fprint(w, sidecarStartHelpText)
	case "ps", "list":
		fmt.Fprint(w, sidecarPSHelpText)
	case "logs":
		fmt.Fprint(w, sidecarLogsHelpText)
	case "restart":
		fmt.Fprint(w, sidecarRestartHelpText)
	case "stop":
		fmt.Fprint(w, sidecarStopHelpText)
	case "rm":
		fmt.Fprint(w, sidecarRmHelpText)
	default:
		return fmt.Errorf("unknown sidecar subcommand %q (expected new, validate, start, ps, logs, restart, stop, or rm)\nRun 'qunerve help sidecar' for usage.", path[0])
	}
	return nil
}

// CtlHelp writes ctl's own scoped help for path — the command words
// following "ctl" — to w. ctl places the operator name before its action
// (validate|status), so path may take a syntax-oriented form
// ("validate"/"status" as path[0], following `qunerve help ctl ...`) or a
// real-invocation form (a name at path[0], the action at path[1],
// following `qunerve ctl <name> <action> --help`). Both resolve to the
// same scoped help; the name, wherever it appears, is discarded rather
// than validated — a help request never resolves an operator through
// OperatorScope. When neither form identifies "validate" or "status",
// this falls back to ctl's own top-level help rather than treating an
// incomplete or syntax-only path as an error: an operator name alone,
// with no action yet, is not a mistake — it just has not said which
// action it wants yet, and ctl's own help already describes both.
