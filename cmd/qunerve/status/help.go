package status

import (
	"fmt"
	"io"
)

const statusHelpText = `Inspect project auth resolution.

Usage:
  qunerve status

Must run from inside a project directory. Performs no write.
`

// SidecarHelp writes sidecar's own scoped help for path — the command
// words following "sidecar" — to w.
func Help(w io.Writer, path []string) error {
	fmt.Fprint(w, statusHelpText)
	return nil
}
