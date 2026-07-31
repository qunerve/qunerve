package ctl

import (
	"fmt"
	"io"
)

const ctlHelpText = `Validate and inspect an operator identity.

Usage:
  qunerve ctl <name> validate
  qunerve ctl <name> status

Must run from inside a project directory. <name> names an operator
resolved through this project's own auth binding.

Run 'qunerve help ctl <command>' for command-specific help.
`

const ctlValidateHelpText = `Validate a named operator's identity.

Usage:
  qunerve ctl <name> validate

Must run from inside a project directory.
`

const ctlStatusHelpText = `Report a named operator's own resolution.

Usage:
  qunerve ctl <name> status

Must run from inside a project directory. Reports the deployment it
names and the broker it would reach — never a credential, private key,
badge payload, or JWT body.
`

func Help(w io.Writer, path []string) error {
	action := ""
	switch {
	case len(path) >= 1 && (path[0] == "validate" || path[0] == "status"):
		action = path[0]
	case len(path) >= 2 && (path[1] == "validate" || path[1] == "status"):
		action = path[1]
	}
	switch action {
	case "validate":
		fmt.Fprint(w, ctlValidateHelpText)
	case "status":
		fmt.Fprint(w, ctlStatusHelpText)
	default:
		fmt.Fprint(w, ctlHelpText)
	}
	return nil
}

// StatusHelp writes status's own scoped help to w. status has no
// subcommands, so any trailing path segments are ignored rather than
// treated as invalid, the same way a leaf command's own leaf arguments
// are ignored everywhere else once the dispatch level itself — here,
// immediately — is identified.
