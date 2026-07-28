package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/qunerve/qunerve/cmd/qunerve/broker"
	"github.com/qunerve/qunerve/cmd/qunerve/domain"
	"github.com/qunerve/qunerve/cmd/qunerve/project"
)

// Injected at build time via -ldflags (see Makefile).
var (
	version = "dev"
	commit  = "none"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "qunerve:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: qunerve <security|deployment|sidecar|broker|ctl|status|version> [flags]")
	}

	switch args[0] {
	case "security":
		return domain.Run(args[1:])
	case "deployment":
		return project.Run(args[1:])
	case "sidecar":
		return project.RunSidecar(args[1:])
	case "broker":
		return broker.Run(args[1:])
	case "ctl":
		return project.RunCtl(args[1:])
	case "status":
		return project.RunStatus(args[1:])
	case "version":
		return cmdVersion()
	default:
		return fmt.Errorf("unknown subcommand %q (expected security, deployment, sidecar, broker, ctl, status, or version)", args[0])
	}
}

func cmdVersion() error {
	fmt.Printf("qunerve %s (commit %s)\n", version, commit)
	return nil
}
