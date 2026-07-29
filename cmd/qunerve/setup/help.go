package setup

import (
	"fmt"
	"io"
)

const newHelpText = `Ensure the named Qunerve directory has project/.

Usage:
  qunerve new [name]

The optional name is the Qunerve child directory name and defaults to
"qunerve". The application project is the immediate current directory, and
its base name becomes the project name. Accepts no configuration flags.

Example:
  qunerve new
  qunerve new infrastructure
`

const initHelpText = `Initialize the immediate current directory as a Qunerve directory.

Usage:
  qunerve init

Takes no arguments or flags. The project name is the base name of the
parent application directory.
`

// NewHelp writes new's own scoped help to w.
func NewHelp(w io.Writer) error {
	fmt.Fprint(w, newHelpText)
	return nil
}

// InitHelp writes init's own scoped help to w.
func InitHelp(w io.Writer) error {
	fmt.Fprint(w, initHelpText)
	return nil
}
