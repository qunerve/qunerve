package project

import (
	"errors"
	"fmt"
	"time"

	iproject "github.com/qunerve/qunerve/internal/project"
)

// StatusUsage is the one-line summary main prints for `qunerve status`.
const StatusUsage = "usage: qunerve status"

// RunStatus implements `qunerve status`: it runs inside a project and
// reports what the binding resolves to — every declared sidecar's badge,
// and every unused badge on either side — without repairing or writing
// anything. Nothing printed here is a credential, private key, badge payload,
// or JWT body.
func RunStatus(args []string) error {
	if len(args) != 0 {
		return errors.New(StatusUsage)
	}
	projectDir, err := discoverProjectDir()
	if err != nil {
		return err
	}
	resolved, err := iproject.Load(projectDir, iproject.StatusScope(), time.Now())
	if err != nil {
		return err
	}
	printStatus(resolved)
	return nil
}

func printStatus(r *iproject.Resolved) {
	fmt.Printf("deployment: %s\n", r.Deployment.Name)
	if r.Insecure {
		fmt.Println("security: none — this deployment runs unsecured")
		return
	}
	fmt.Printf("security: required (domain %s)\n\n", r.Binding.Domain)

	fmt.Println("sidecars:")
	if len(r.Status.Sidecars) == 0 {
		fmt.Println("  (none declared)")
	}
	for _, s := range r.Status.Sidecars {
		if s.Problem != "" {
			fmt.Printf("  ! %s — %s\n", s.Name, s.Problem)
		} else {
			fmt.Printf("  %s — OK\n", s.Name)
		}
	}
	fmt.Println()

	printUnusedBadges("unused sidecar badges", r.Status.UnusedSidecarBadges)
	printUnusedBadges("unused operator badges", r.Status.UnusedOperatorBadges)
}

func printUnusedBadges(label string, badges []iproject.BadgeStatus) {
	fmt.Printf("%s:\n", label)
	if len(badges) == 0 {
		fmt.Println("  (none)")
		fmt.Println()
		return
	}
	for _, b := range badges {
		if b.Problem != "" {
			fmt.Printf("  ! %s — %s\n", b.Name, b.Problem)
		} else {
			fmt.Printf("  %s\n", b.Name)
		}
	}
	fmt.Println()
}
