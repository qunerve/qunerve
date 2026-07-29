package domain

import (
	"errors"
	"fmt"

	"github.com/qunerve/qunerve/internal/security/layout"
	"github.com/qunerve/qunerve/internal/security/workspace"
)

const (
	badgeUsage        = "usage: qunerve security badge <new|reissue> [flags]"
	badgeNewUsage     = "usage: qunerve security badge new <sidecar|operator> <name> [<name>...]"
	badgeReissueUsage = "usage: qunerve security badge reissue <sidecar|operator> <name>"
)

func runBadge(args []string) error {
	if len(args) == 0 {
		return errors.New(badgeUsage)
	}
	switch args[0] {
	case "new":
		return cmdBadgeNew(args[1:])
	case "reissue":
		return cmdBadgeReissue(args[1:])
	default:
		return fmt.Errorf("unknown security badge subcommand %q (expected new or reissue)\nRun 'qunerve help security badge' for usage.", args[0])
	}
}

// cmdBadgeNew implements `qunerve security badge new <kind> <name>...`.
//
// It must run from a domain directory. Names are processed independently:
// one that already has a badge does not stop the rest from being created,
// and every name that succeeds before a failure keeps its badge.
func cmdBadgeNew(args []string) error {
	kind, names, err := parseKindAndNames(args, badgeNewUsage, 1)
	if err != nil {
		return err
	}

	dom, err := workspace.OpenForWriting(".")
	if err != nil {
		return err
	}
	issued, issueErr := workspace.IssueBadges(dom, kind, names)
	for _, name := range issued {
		path, _ := dom.Paths().Deployment().Badge(kind, name)
		fmt.Printf("created %s badge %q at %s\n", kind, name, path)
	}
	if issueErr != nil {
		return issueErr
	}
	return nil
}

// cmdBadgeReissue implements `qunerve security badge reissue <kind> <name>`.
//
// This replaces a credential; it does not revoke the one it replaces. The
// previous badge remains valid until it expires on its own — reissue is for
// planned rotation, not for responding to a leak.
func cmdBadgeReissue(args []string) error {
	kind, names, err := parseKindAndNames(args, badgeReissueUsage, 1)
	if err != nil {
		return err
	}
	if len(names) != 1 {
		return fmt.Errorf("reissue replaces exactly one badge at a time\n%s", badgeReissueUsage)
	}
	name := names[0]

	dom, err := workspace.OpenForWriting(".")
	if err != nil {
		return err
	}
	if err := workspace.ReissueBadge(dom, kind, name); err != nil {
		return err
	}
	path, _ := dom.Paths().Deployment().Badge(kind, name)
	fmt.Printf("reissued %s badge %q at %s\n", kind, name, path)
	fmt.Println()
	fmt.Println("This replaces the credential; it does not revoke the one it replaces.")
	fmt.Println("The previous badge remains valid until it expires on its own.")
	return nil
}

// parseKindAndNames validates the shared `<kind> <name>...` argument shape.
// minNames lets badge reissue insist on exactly one while badge new accepts a
// batch.
func parseKindAndNames(args []string, usage string, minNames int) (layout.Kind, []string, error) {
	if len(args) < 1+minNames {
		return "", nil, errors.New(usage)
	}
	kind := layout.Kind(args[0])
	if !kind.Valid() {
		return "", nil, fmt.Errorf("unknown badge kind %q (expected sidecar or operator)\n%s", args[0], usage)
	}
	names := args[1:]
	for _, name := range names {
		if !layout.ValidName(name) {
			return "", nil, fmt.Errorf("invalid name %q: use letters, digits, '-', or '_'", name)
		}
	}
	return kind, names, nil
}
