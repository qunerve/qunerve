package sidecar

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	runtimev1 "github.com/qunerve/qunerve/api/runtime/v1"
	"github.com/qunerve/qunerve/internal/infra/cliprocess"
	iproject "github.com/qunerve/qunerve/internal/project"
)

// encodeInstancePointer/decodeInstancePointer pack the things identifying a
// tracked sidecar instance — its project directory, its declared name, and
// the launch identity token its own runtime was started with — into
// cliprocess.Instance's single ConfigPath string field. A null byte
// separates them: it cannot appear in a filepath accepted by the os package
// or in a newBootID token, so decoding is unambiguous. Name and token can differ from the
// tracked id itself, since --name lets more than one instance of the same
// declared sidecar run under different tracked ids.
func encodeInstancePointer(projectDir, sidecarName, token string) string {
	return projectDir + "\x00" + sidecarName + "\x00" + token
}

func decodeInstancePointer(s string) (projectDir, sidecarName, token string, err error) {
	parts := strings.SplitN(s, "\x00", 3)
	if len(parts) != 3 {
		return "", "", "", errors.New("malformed instance pointer")
	}
	return parts[0], parts[1], parts[2], nil
}

// resolveSocketPath resolves a sidecar's declared ipc_socket_path against
// the project directory it was declared in. A declaration's socket path is
// routinely relative (e.g. sidecar new's default .qunerve/run/<name>.sock)
// — correct for the daemon itself, which always runs with the project
// directory as its own working directory (runSidecarDetached sets cmd.Dir
// explicitly), but wrong for a CLI command like ps or stop dialing that
// same path relative to whatever directory it happens to be invoked from
// instead.
func resolveSocketPath(projectDir, ipcSocketPath string) string {
	if filepath.IsAbs(ipcSocketPath) {
		return ipcSocketPath
	}
	return filepath.Join(projectDir, ipcSocketPath)
}

// dialSidecarControl dials the control socket of the sidecar named
// sidecarName in projectDir, resolving its declared (possibly relative)
// ipc_socket_path against projectDir first.
func dialSidecarControl(projectDir, sidecarName string) (*grpc.ClientConn, error) {
	cfg, err := iproject.LoadSidecarConfig(projectDir, sidecarName)
	if err != nil {
		return nil, err
	}
	socketPath := resolveSocketPath(projectDir, cfg.Node.IPCSocketPath)
	return grpc.NewClient("unix://"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
}

// startupGrace bounds how long a dial failure against an instance's own
// socket is attributed to "still starting" rather than "unreachable" —
// the window between the OS process starting and its UDS listener
// actually binding the socket.
const startupGrace = 5 * time.Second

// statusDialTimeout bounds a single instance's Status query so one slow or
// wedged instance cannot hang `sidecar ps` for the rest of the fleet.
const statusDialTimeout = 500 * time.Millisecond

func cmdSidecarPS(args []string) error {
	fs := flag.NewFlagSet("sidecar ps", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}

	instances, err := cliprocess.List()
	if err != nil {
		return err
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	defer w.Flush() //nolint:errcheck // best-effort output
	fmt.Fprintln(w, "INSTANCE\tPID\tPROCESS\tCONTROL")
	for _, in := range instances {
		process := "stopped"
		control := "-"
		if in.Alive {
			process = "running"
			control = controlStatus(in)
		}
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", in.ID, in.PID, process, control)
	}
	return nil
}

// controlStatus reports in's control-plane status by querying its own
// socket. It is one of two independent axes alongside OS process status: a
// process can be running while its control status is unreachable (e.g. it
// can't reach the broker at all).
func controlStatus(in cliprocess.Instance) string {
	projectDir, sidecarName, _, err := decodeInstancePointer(in.ConfigPath)
	if err != nil {
		return startingOrUnreachable(in)
	}
	conn, err := dialSidecarControl(projectDir, sidecarName)
	if err != nil {
		return startingOrUnreachable(in)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), statusDialTimeout)
	defer cancel()
	resp, err := runtimev1.NewQunerveRuntimeClient(conn).Status(ctx, &runtimev1.StatusRequest{})
	if err != nil {
		return startingOrUnreachable(in)
	}
	if !resp.BrokerConnected {
		return "degraded"
	}
	return "ready"
}

// startingOrUnreachable maps a dial/RPC failure to "starting" within
// startupGrace of the process's own start time, and to "unreachable"
// afterward — the same failure means something different depending on how
// long the process has had to bind its socket.
func startingOrUnreachable(in cliprocess.Instance) string {
	if time.Since(in.StartedAt) < startupGrace {
		return "starting"
	}
	return "unreachable"
}

// logsPollInterval is the base interval logs -f checks for new bytes at;
// it backs off (see tailFollow) when nothing new has been written, so an
// idle instance's `logs -f` doesn't spin.
const logsPollInterval = 200 * time.Millisecond
const logsPollBackoffMax = 2 * time.Second

func cmdSidecarLogs(args []string) error {
	fs := flag.NewFlagSet("sidecar logs", flag.ContinueOnError)
	follow := fs.Bool("f", false, "follow the log as new lines are written")
	if err := fs.Parse(reorderBoolFlags(args, "f")); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: qunerve sidecar logs [-f] <instance>")
	}
	id := fs.Arg(0)

	in, err := cliprocess.Get(id)
	if err != nil {
		return err
	}

	f, err := os.Open(in.LogPath)
	if err != nil {
		return fmt.Errorf("open log for %s: %w", id, err)
	}
	defer f.Close()

	if _, err := io.Copy(os.Stdout, f); err != nil {
		return fmt.Errorf("read log for %s: %w", id, err)
	}
	if !*follow {
		return nil
	}
	return tailFollow(f, os.Stdout)
}

// tailFollow polls f for bytes appended after the current read position,
// copying them to w as they appear. It never re-reads from the start of
// the file, and backs off its poll interval when a tick finds nothing,
// instead of busy-polling.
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

// stopPollInterval and stopTimeout bound how long `stop` waits for a
// SIGTERM'd instance to deregister itself before reporting failure.
const stopPollInterval = 200 * time.Millisecond
const stopTimeout = 30 * time.Second

func cmdSidecarStop(args []string) error {
	fs := flag.NewFlagSet("sidecar stop", flag.ContinueOnError)
	force := fs.Bool("force", false, "escalate to SIGKILL if the instance does not stop within the timeout")
	if err := fs.Parse(reorderBoolFlags(args, "force")); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: qunerve sidecar stop [--force] <instance>")
	}
	return stopInstance(fs.Arg(0), *force, stopTimeout, stopPollInterval)
}

// identityDialTimeout bounds the control-socket round trip
// verifyLaunchIdentity makes to confirm a live PID still belongs to the
// instance it is about to be signaled as — long enough to tolerate a
// briefly busy sidecar, short enough that a genuinely gone instance
// doesn't hang `stop`.
const identityDialTimeout = 2 * time.Second

// verifyLaunchIdentity confirms in's tracked PID is still answering as the
// exact instance cliprocess recorded, not merely that some process is
// alive at that PID. Liveness alone (a signal-0 probe) is satisfied by any
// process holding that PID number, including one the OS has since recycled
// it to after the original instance exited without deregistering (e.g.
// kill -9, OOM, host crash) — a real risk on a long-lived, busy host, and
// exactly what would make `stop`/`--force` signal an unrelated process.
// Dialing the instance's own control socket and comparing the launch
// identity its Status RPC reports against the token this instance was
// Finalized with closes that gap: an unrelated process holding a reused
// PID is not listening on this socket at all, and a different qunerve
// instance that happened to reuse it would report a different token —
// either case is refused here rather than silently signaled.
//
// There is no bypass for a freshly started instance: a caller must not
// signal a PID it cannot verify, ever, including while the instance is
// still starting. A dial/RPC failure within startupGrace of the instance's
// own recorded start time is reported as "still starting" rather than
// "possibly reused" — the two look identical from here (neither can dial
// the socket yet), but only the message differs; the caller gets no
// signal either way and must retry once the instance is actually up.
//
// This still leaves a narrow window between this check succeeding and the
// caller's own Signal call, during which the verified process could exit
// and the OS could reuse its PID before the signal is delivered. Closing
// that gap fully would need a stable OS process handle/identity (e.g. a
// pidfd) instead of a bare PID, or a verified shutdown RPC the instance
// itself acts on rather than an external signal — neither exists yet.
// Verifying immediately before signaling narrows the window as far as a
// PID-based design allows, but does not eliminate it. A fully race-free stop
// requires a stable operating-system process handle or a verified shutdown
// RPC executed by the sidecar itself.
func verifyLaunchIdentity(in cliprocess.Instance) error {
	projectDir, sidecarName, token, err := decodeInstancePointer(in.ConfigPath)
	if err != nil {
		return fmt.Errorf("malformed instance record for %s: %w", in.ID, err)
	}
	conn, err := dialSidecarControl(projectDir, sidecarName)
	if err != nil {
		return unverifiableInstanceError(in, err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), identityDialTimeout)
	defer cancel()
	resp, err := runtimev1.NewQunerveRuntimeClient(conn).Status(ctx, &runtimev1.StatusRequest{})
	if err != nil {
		return unverifiableInstanceError(in, err)
	}
	if resp.InstanceId != token {
		return fmt.Errorf("pid %d no longer answers as %s (its control socket reports a different instance); "+
			"the OS may have reused this pid — refusing to signal it (run `sidecar rm %s` if it is confirmed gone)",
			in.PID, in.ID, in.ID)
	}
	return nil
}

// unverifiableInstanceError distinguishes "still starting, retry" from
// "possibly a reused pid" for the same underlying symptom (the control
// socket did not answer): within startupGrace of the instance's own
// recorded start time, a freshly started instance's listener may simply
// not be up yet; past it, the same failure is the one PID reuse produces.
// Either way, the caller gets no signal — only the guidance differs.
func unverifiableInstanceError(in cliprocess.Instance, cause error) error {
	if time.Since(in.StartedAt) < startupGrace {
		return fmt.Errorf("%s is still starting; its control socket is not reachable yet — retry in a moment: %w", in.ID, cause)
	}
	return fmt.Errorf("could not verify pid %d still belongs to %s: %w", in.PID, in.ID, cause)
}

// stopInstance sends SIGTERM to id's tracked process and waits for its own
// deferred Deregister to remove it — that disappearance is the "did it
// actually stop" signal, not a fixed sleep. timeout/poll are parameters so
// tests can exercise the force-escalation path without waiting on the real
// production timeout.
func stopInstance(id string, force bool, timeout, poll time.Duration) error {
	in, err := cliprocess.Get(id)
	if err != nil {
		return err
	}
	if !in.Alive {
		return fmt.Errorf("instance %s is not running", id)
	}
	if err := verifyLaunchIdentity(in); err != nil {
		return err
	}
	// Captured before SIGTERM: what the force path below must still match
	// to prove it would signal the exact launch this call already
	// verified, not merely something currently tracked under the same id.
	originalPID := in.PID
	_, _, originalToken, err := decodeInstancePointer(in.ConfigPath)
	if err != nil {
		return fmt.Errorf("malformed instance record for %s: %w", id, err)
	}

	proc, err := os.FindProcess(originalPID)
	if err != nil {
		return fmt.Errorf("find process %d for %s: %w", originalPID, id, err)
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("signal %s (pid %d): %w", id, originalPID, err)
	}

	if waitDeregistered(id, timeout, poll) {
		fmt.Printf("%s stopped\n", id)
		return nil
	}

	// Timeout without a clean shutdown: never escalate silently. An
	// operator who wants SIGKILL has to ask for it.
	if !force {
		return fmt.Errorf("%s did not stop within %s (retry with --force to send SIGKILL)", id, timeout)
	}

	// Re-fetched rather than reusing the state above: stopTimeout can be
	// long enough for id to have been claimed again by an unrelated
	// relaunch of the same sidecar before force ever runs — its own clean
	// exit deregistering it, followed by `sidecar start` reusing id, both
	// while this call was still waiting. A failed Get means no
	// registration at all: something already resolved this, so there is
	// nothing left to signal. But a *successful* Get is not enough by
	// itself: it only proves *some* instance is tracked under id now, not
	// that it is the launch this call verified and sent SIGTERM to — a
	// relaunch reusing id would pass its own Get and its own
	// verifyLaunchIdentity (it verifies correctly against its own new PID
	// and token), while `proc` above still refers to the *original* PID,
	// which the OS may since have reused for an unrelated process.
	// Requiring the re-fetched PID and token to both still equal what was
	// captured before SIGTERM is what catches a relaunch: re-verifying the
	// re-fetched instance alone cannot, since the new launch verifies
	// against itself just fine. Only once both match is a process handle
	// created from the re-fetched PID — never the stale one captured
	// above — and signaled.
	in, err = cliprocess.Get(id)
	if err != nil {
		fmt.Printf("%s already stopped\n", id)
		return nil
	}
	_, _, token, decodeErr := decodeInstancePointer(in.ConfigPath)
	if in.PID != originalPID || decodeErr != nil || token != originalToken {
		fmt.Printf("%s already stopped (a new instance now runs under this id)\n", id)
		return nil
	}
	if err := verifyLaunchIdentity(in); err != nil {
		return err
	}
	proc, err = os.FindProcess(in.PID)
	if err != nil {
		return fmt.Errorf("find process %d for %s: %w", in.PID, id, err)
	}
	if err := proc.Signal(syscall.SIGKILL); err != nil {
		return fmt.Errorf("force-kill %s (pid %d): %w", id, in.PID, err)
	}
	if err := cliprocess.Deregister(id); err != nil {
		return fmt.Errorf("deregister %s after force-kill: %w", id, err)
	}
	fmt.Printf("%s force-killed\n", id)
	return nil
}

// waitDeregistered polls until id is no longer tracked (cliprocess.Get
// errors, meaning something called Deregister), up to timeout. Reports
// whether it deregistered in time.
func waitDeregistered(id string, timeout, poll time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := cliprocess.Get(id); err != nil {
			return true
		}
		time.Sleep(poll)
	}
	return false
}

// cmdSidecarRestart is stop followed by start --detach against the same
// tracked project/sidecar pointer and instance id — no new mechanism, the
// two existing operations composed. A failed stop leaves the original
// process alone rather than risking a duplicate instance.
func cmdSidecarRestart(args []string) error {
	fs := flag.NewFlagSet("sidecar restart", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: qunerve sidecar restart <instance>")
	}
	id := fs.Arg(0)

	in, err := cliprocess.Get(id)
	if err != nil {
		return err
	}
	if in.Alive {
		if err := stopInstance(id, false, stopTimeout, stopPollInterval); err != nil {
			return fmt.Errorf("restart %s: %w", id, err)
		}
	}
	projectDir, sidecarName, _, err := decodeInstancePointer(in.ConfigPath)
	if err != nil {
		return fmt.Errorf("restart %s: %w", id, err)
	}
	return runSidecarDetached(projectDir, sidecarName, id)
}

// cmdSidecarRm removes a stopped instance's tracked directory — cleanup
// for a process that was killed out from under its own deferred
// Deregister (kill -9, OOM, host crash). It refuses on a live instance
// rather than orphaning a still-running process's tracked state.
func cmdSidecarRm(args []string) error {
	fs := flag.NewFlagSet("sidecar rm", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: qunerve sidecar rm <instance>")
	}
	id := fs.Arg(0)

	in, err := cliprocess.Get(id)
	if err != nil {
		return err
	}
	if in.Alive {
		return fmt.Errorf("instance %s is still running; stop it first", id)
	}
	if err := cliprocess.Deregister(id); err != nil {
		return err
	}
	fmt.Printf("%s removed\n", id)
	return nil
}

// reorderBoolFlags moves any argument matching one of the given boolean
// flag names (with either a "-" or "--" prefix) to the front of args,
// preserving the relative order within each group. flag.FlagSet only
// parses flags up to the first non-flag token, so without this, a boolean
// flag given after a command's positional argument (e.g. `logs demo -f`,
// `stop demo --force`) would silently be treated as a second positional
// argument instead of being recognized.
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
