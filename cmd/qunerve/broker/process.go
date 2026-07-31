package broker

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	iproject "github.com/qunerve/qunerve/internal/project"

	"github.com/qunerve/qunerve/internal/broker/lifecycle"
)

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("broker status", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve broker status", fs.Arg(0))
	}

	projectDir, err := iproject.DiscoverDir("broker")
	if err != nil {
		return err
	}

	status, err := newLifecycleService().Status(context.Background(), projectDir)
	if err != nil {
		if errors.Is(err, lifecycle.ErrNotRunning) {
			fmt.Println("broker: not running")
			return nil
		}
		// Try to see if it's dial error (stale registration)
		if strings.Contains(err.Error(), "dial") || strings.Contains(err.Error(), "handshake") {
			fmt.Println("broker: not running (stale registration)")
			return nil
		}
		return err
	}

	fmt.Printf("process:   %s\n", status.Process)
	fmt.Printf("nats:      %s\n", status.NATS)
	fmt.Printf("jetstream: %s\n", status.JetStream)
	fmt.Printf("resources: %s\n", status.Resources)
	if status.Warning != "" {
		fmt.Println(status.Warning)
	}
	return nil
}

// logsPollInterval/logsPollBackoffMax mirror cmd/qunerve/sidecar's own
// `sidecar logs -f` tailing cadence.
const logsPollInterval = 200 * time.Millisecond
const logsPollBackoffMax = 2 * time.Second

// cmdLogs implements `qunerve broker logs [-f]`: the broker's own durable
// log file, the same append-only stream of NATS server events and
// Qunerve lifecycle diagnostics the broker writes throughout its
// lifetime. It reads directly from
// internal/broker.Workspace.LogPath() — a deterministic, project-relative
// path — rather than requiring an active cliprocess registration: the log
// file is append-only and outlives any single launch, so a failed start
// or a stopped broker must not make its already-written diagnostics
// unreadable.
func cmdLogs(args []string) error {
	fs := flag.NewFlagSet("broker logs", flag.ContinueOnError)
	follow := fs.Bool("f", false, "follow the log as new lines are written")
	if err := fs.Parse(reorderBoolFlags(args, "f")); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve broker logs [-f]", fs.Arg(0))
	}

	projectDir, err := iproject.DiscoverDir("broker")
	if err != nil {
		return err
	}

	logPath, err := newLifecycleService().LogPath(context.Background(), projectDir)
	if err != nil {
		return err
	}

	f, err := os.Open(logPath)
	if err != nil {
		return fmt.Errorf("open broker log: %w", err)
	}
	defer f.Close()

	if _, err := io.Copy(os.Stdout, f); err != nil {
		return fmt.Errorf("read broker log: %w", err)
	}
	if !*follow {
		return nil
	}
	return tailFollow(f, os.Stdout)
}

// tailFollow polls f for bytes appended after the current read position,
// copying them to w as they appear. Mirrors cmd/qunerve/sidecar's own
// tailFollow — never re-reads from the start of the file, and backs off
// its poll interval when a tick finds nothing.
func tailFollow(f *os.File, w io.Writer) error {
	interval := logsPollInterval
	for {
		n, err := io.Copy(w, f)
		if err != nil {
			return err
		}
		if n > 0 {
			interval = logsPollInterval
		} else if interval < logsPollBackoffMax {
			interval *= 2
			if interval > logsPollBackoffMax {
				interval = logsPollBackoffMax
			}
		}
		time.Sleep(interval)
	}
}

func cmdStop(args []string) error {
	fs := flag.NewFlagSet("broker stop", flag.ContinueOnError)
	force := fs.Bool("force", false, "escalate to SIGKILL if the broker does not stop within the timeout")
	if err := fs.Parse(reorderBoolFlags(args, "force")); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve broker stop [--force]", fs.Arg(0))
	}

	projectDir, err := iproject.DiscoverDir("broker")
	if err != nil {
		return err
	}

	res, err := newLifecycleService().Stop(context.Background(), projectDir, *force)
	if err != nil {
		return err
	}

	if res.AlreadyStopped || res.NewInstanceFound {
		if res.AlreadyStopped {
			return errors.New("broker not registered")
		}
		fmt.Println("broker already stopped (a new instance now runs for this project)")
	} else if res.ForceKilled {
		fmt.Println("broker force-killed")
	} else {
		fmt.Println("broker stopped")
	}
	return nil
}

func cmdRestart(args []string) error {
	fs := flag.NewFlagSet("broker restart", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve broker restart", fs.Arg(0))
	}

	projectDir, err := iproject.DiscoverDir("broker")
	if err != nil {
		return err
	}

	res, err := newLifecycleService().Restart(context.Background(), projectDir)
	if err != nil {
		return err
	}

	fmt.Printf("broker started (pid %d)\n", res.PID)
	return nil
}

// reorderBoolFlags moves any argument matching one of the given boolean
// flag names to the front of args. Mirrors cmd/qunerve/sidecar's own
// reorderBoolFlags — flag.FlagSet only parses flags up to the first
// non-flag token, so without this a boolean flag given after a
// command's own arguments would be silently misparsed.
func reorderBoolFlags(args []string, names ...string) []string {
	isFlag := func(a string) bool {
		trimmed := strings.TrimLeft(a, "-")
		for _, n := range names {
			if trimmed == n {
				return true
			}
		}
		return false
	}
	flags := make([]string, 0, len(args))
	rest := make([]string, 0, len(args))
	for _, a := range args {
		if isFlag(a) {
			flags = append(flags, a)
		} else {
			rest = append(rest, a)
		}
	}
	return append(flags, rest...)
}
