package setup

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/qunerve/qunerve/internal/compose/localroot"
)

// InitUsage is the one-line summary main prints for `qunerve init`.
const InitUsage = "usage: qunerve init"

// RunInit implements `qunerve init`: it takes no positional arguments or
// flags and initializes the immediate current directory instead of
// creating another one.
func RunInit(args []string) error {
	if len(args) != 0 {
		return fmt.Errorf("unexpected argument %q\n%s", args[0], InitUsage)
	}

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("determine working directory: %w", err)
	}

	if err := localroot.InitializeProject(localroot.InitializeProjectOptions{RootDir: cwd}); err != nil {
		return err
	}

	fmt.Println("created project")
	fmt.Println()
	fmt.Println("Next:\n  qunerve broker start")
	fmt.Println()
	fmt.Printf("To add local auth instead of running unsecured, from %s:\n", filepath.Dir(cwd))
	fmt.Printf("  qunerve auth new %s\n", filepath.Base(cwd))
	return nil
}
