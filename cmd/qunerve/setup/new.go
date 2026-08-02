// Package setup implements `qunerve new` and `qunerve init`, the two
// project-creation entry points into the local Qunerve directory layout.
// Both call internal/compose/localroot, the one package allowed to reach both
// internal/project and authority material.
package setup

import (
	"fmt"
	"os"
	"strings"

	"github.com/qunerve/qunerve/internal/compose/localroot"
)

// NewUsage is the one-line summary main prints for `qunerve new`.
const NewUsage = "usage: qunerve new [name]"

// RunNew implements `qunerve new [name]`. The optional positional name is
// one validated Qunerve directory name, not a path; it accepts no
// configuration flags and no additional positional arguments.
func RunNew(args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("unexpected argument %q\n%s", args[1], NewUsage)
	}
	var name string
	if len(args) == 1 {
		if strings.HasPrefix(args[0], "-") {
			return fmt.Errorf("unexpected flag %q\n%s", args[0], NewUsage)
		}
		name = args[0]
	}

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("determine working directory: %w", err)
	}

	if err := localroot.NewProject(localroot.NewProjectOptions{Name: name, ParentDir: cwd}); err != nil {
		return err
	}

	childName := name
	if childName == "" {
		childName = "qunerve"
	}
	fmt.Printf("created %s/project\n", childName)
	fmt.Println()
	fmt.Println("To add local auth instead of running unsecured, from this directory:")
	fmt.Printf("  qunerve auth new%s\n", nameArgSuffix(name))
	fmt.Println()
	fmt.Printf("Next:\n  cd %s\n  qunerve broker start\n", childName)
	return nil
}

// nameArgSuffix renders name as a trailing CLI argument, or nothing when
// name is empty — used to print the follow-up command with the same
// explicit name the user gave, if any.
func nameArgSuffix(name string) string {
	if name == "" {
		return ""
	}
	return " " + name
}
