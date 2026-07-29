package broker

import (
	"fmt"
	"io"
)

const brokerHelpText = `Manage the project's embedded NATS broker.

Usage:
  qunerve broker config <show|validate>
  qunerve broker start
  qunerve broker status
  qunerve broker logs [-f]
  qunerve broker restart
  qunerve broker stop [--force]

Must run from inside a project directory.

Run 'qunerve help broker <command>' for command-specific help.
`

const brokerConfigHelpText = `Show or validate the broker's effective configuration.

Usage:
  qunerve broker config show
  qunerve broker config validate

Run 'qunerve help broker config <command>' for command-specific help.
`

const brokerConfigShowHelpText = `Print the broker's effective configuration.

Usage:
  qunerve broker config show

Must run from inside a project directory. Prints the exact bytes
'broker start' would use — never any secret material.
`

const brokerConfigValidateHelpText = `Validate the broker's effective configuration.

Usage:
  qunerve broker config validate

Must run from inside a project directory. Runs the same checks
'broker start' runs before spawning a child, without starting anything.
`

const brokerStartHelpText = `Start the project's embedded NATS broker.

Usage:
  qunerve broker start

Must run from inside a project directory. Obeys the project's declared
security mode and waits until the broker is fully ready.
`

const brokerStatusHelpText = `Report the managed broker's readiness.

Usage:
  qunerve broker status

Must run from inside a project directory.
`

const brokerLogsHelpText = `Print the managed broker's log.

Usage:
  qunerve broker logs [-f]

Must run from inside a project directory.

Options:
  -f   follow the log as new lines are written
`

const brokerRestartHelpText = `Restart the managed broker.

Usage:
  qunerve broker restart

Must run from inside a project directory. Stops the running broker, then
starts it again; never modifies security material or JetStream data.
`

const brokerStopHelpText = `Stop the managed broker.

Usage:
  qunerve broker stop [--force]

Must run from inside a project directory.

Options:
  --force   escalate to SIGKILL if the broker does not stop within the timeout
`

// Help writes broker's own scoped help for path — the command words
// following "broker" — to w. Hidden flags carried by 'broker start' for
// its own re-exec'd child process are never shown here and never
// suggested as something a user should invoke directly.
func Help(w io.Writer, path []string) error {
	if len(path) == 0 {
		fmt.Fprint(w, brokerHelpText)
		return nil
	}
	switch path[0] {
	case "config":
		return configHelp(w, path[1:])
	case "start":
		fmt.Fprint(w, brokerStartHelpText)
	case "status":
		fmt.Fprint(w, brokerStatusHelpText)
	case "logs":
		fmt.Fprint(w, brokerLogsHelpText)
	case "restart":
		fmt.Fprint(w, brokerRestartHelpText)
	case "stop":
		fmt.Fprint(w, brokerStopHelpText)
	default:
		return fmt.Errorf("unknown broker subcommand %q (expected config, start, status, logs, restart, or stop)\nRun 'qunerve help broker' for usage.", path[0])
	}
	return nil
}

func configHelp(w io.Writer, path []string) error {
	if len(path) == 0 {
		fmt.Fprint(w, brokerConfigHelpText)
		return nil
	}
	switch path[0] {
	case "show":
		fmt.Fprint(w, brokerConfigShowHelpText)
	case "validate":
		fmt.Fprint(w, brokerConfigValidateHelpText)
	default:
		return fmt.Errorf("unknown broker config subcommand %q (expected show or validate)\nRun 'qunerve help broker config' for usage.", path[0])
	}
	return nil
}
