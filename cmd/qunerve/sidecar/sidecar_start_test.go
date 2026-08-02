package sidecar

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/infra/cliprocess"
	"github.com/qunerve/qunerve/internal/infra/clitest"
)

// processAlive reports whether pid names a running process, via the same
// signal-0 liveness probe internal/infra/cliprocess uses internally (it is not
// exported, so this test rebuilds the one-line check locally).
func processAlive(pid int) bool {
	return syscall.Kill(pid, 0) == nil
}

func TestRunSidecarDetachedRegistersAndPSReportsRunning(t *testing.T) {
	setRunDir(t)
	withFakeDaemon(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")

	if err := runSidecarDetached(projectDir, "payment", "payment"); err != nil {
		t.Fatalf("runSidecarDetached() = %v, want success", err)
	}
	t.Cleanup(func() { stopInstance("payment", true, 2*time.Second, 20*time.Millisecond) }) //nolint:errcheck

	in, err := cliprocess.Get("payment")
	if err != nil {
		t.Fatalf("Get() = %v, want the detached instance to be tracked", err)
	}
	if !in.Alive {
		t.Fatal("detached instance reports not alive immediately after starting")
	}
	if in.ConfigPath == "" {
		t.Fatal("detached instance has no recorded instance pointer")
	}
	if _, err := os.Stat(in.LogPath); err != nil {
		t.Fatalf("log file %s: %v, want it to exist", in.LogPath, err)
	}
}

func TestRunSidecarDetachedRejectsDuplicateName(t *testing.T) {
	setRunDir(t)
	withFakeDaemon(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")

	if err := runSidecarDetached(projectDir, "payment", "payment"); err != nil {
		t.Fatalf("first runSidecarDetached() = %v, want success", err)
	}
	t.Cleanup(func() { stopInstance("payment", true, 2*time.Second, 20*time.Millisecond) }) //nolint:errcheck

	if err := runSidecarDetached(projectDir, "payment", "payment"); err == nil {
		t.Fatal("second runSidecarDetached() with the same name = nil, want ErrAlreadyRunning")
	}
}

func TestRunSidecarDetachedRejectsUndeclaredSidecar(t *testing.T) {
	setRunDir(t)
	withFakeDaemon(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")

	if err := runSidecarDetached(projectDir, "does-not-exist", "payment"); err == nil {
		t.Fatal("runSidecarDetached() with an undeclared sidecar = nil, want an error")
	}
	if _, err := cliprocess.Get("payment"); err == nil {
		t.Fatal("a rejected sidecar should never register an instance")
	}
}

func TestCmdSidecarRestartCyclesTheInstance(t *testing.T) {
	setRunDir(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")

	// The instance being restarted only needs to be *something* alive
	// that reacts to being stopped; a plain long-running process plus a
	// simulated self-deregister (the same technique
	// TestStopInstanceSucceedsOnCleanDeregister uses) exercises
	// cmdSidecarRestart's real stop-then-start orchestration without
	// depending on a real process's own signal handling.
	registerLiveInstance(t, "payment", projectDir, "payment")
	firstPID, err := cliprocess.Get("payment")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		cliprocess.Deregister("payment") //nolint:errcheck
	}()

	// The restart's own re-launch does need a real subprocess, so the
	// fake daemon is wired in for that half.
	withFakeDaemon(t)

	if err := cmdSidecarRestart([]string{"payment"}); err != nil {
		t.Fatalf("cmdSidecarRestart() = %v, want success", err)
	}
	t.Cleanup(func() { stopInstance("payment", true, 2*time.Second, 20*time.Millisecond) }) //nolint:errcheck

	second, err := cliprocess.Get("payment")
	if err != nil {
		t.Fatalf("Get() after restart = %v, want the instance to be tracked again", err)
	}
	if second.PID == firstPID.PID {
		t.Fatal("restarted instance has the same PID as the one that was stopped")
	}
}

// TestRunSidecarDetachedKillsLosingChildOnClaimRace is the regression for
// leaving a losing claim's already-started child running and untracked.
// It reproduces the narrow window between runSidecarDetached's own Claim
// and its later Finalize deterministically, via afterSpawnHook, by
// claiming and finalizing a competing registration for the same id in
// between — exactly the sequence that makes Finalize return
// ErrClaimSuperseded. runSidecarDetached must then kill and reap the
// child it itself spawned, and must leave the competing (winning)
// registration untouched.
func TestRunSidecarDetachedKillsLosingChildOnClaimRace(t *testing.T) {
	setRunDir(t)
	withFakeDaemon(t)
	projectDir := clitest.InsecureProjectFixture(t, "payment")

	var winnerPID, loserPID int
	afterSpawnHook = func(pid int) {
		loserPID = pid

		winner, err := cliprocess.Claim(context.Background(), "payment")
		if err != nil {
			t.Fatalf("competing Claim() = %v, want success", err)
		}
		cmd := exec.Command("sleep", "300")
		if err := cmd.Start(); err != nil {
			t.Fatalf("start competing process: %v", err)
		}
		t.Cleanup(func() { cmd.Process.Kill() }) //nolint:errcheck // best-effort cleanup
		winnerPID = cmd.Process.Pid
		if err := cliprocess.Finalize(winner, winnerPID, "winner"); err != nil {
			t.Fatalf("competing Finalize() = %v, want success", err)
		}
	}
	t.Cleanup(func() { afterSpawnHook = nil })

	// cmd.Wait() inside runSidecarDetached's ErrClaimSuperseded branch
	// blocks until the loser is actually reaped, so by the time this call
	// returns, no further waiting is needed to observe it as dead.
	err := runSidecarDetached(projectDir, "payment", "payment")
	if !errors.Is(err, cliprocess.ErrClaimSuperseded) {
		t.Fatalf("runSidecarDetached() = %v, want ErrClaimSuperseded", err)
	}

	if processAlive(loserPID) {
		t.Errorf("losing child (pid %d) is still alive after runSidecarDetached returned", loserPID)
	}

	in, err := cliprocess.Get("payment")
	if err != nil {
		t.Fatalf("Get() = %v, want the winning registration to remain tracked", err)
	}
	if in.PID != winnerPID {
		t.Fatalf("Get().PID = %d, want the winner's pid %d — the loser must not have overwritten it", in.PID, winnerPID)
	}
	t.Cleanup(func() { stopInstance("payment", true, 2*time.Second, 20*time.Millisecond) }) //nolint:errcheck
}
