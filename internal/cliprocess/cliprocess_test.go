package cliprocess

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// setRunDir isolates BaseDir to a fresh temp directory per test, so tests
// never touch a real ~/.qunerve/run.
func setRunDir(t *testing.T) {
	t.Helper()
	t.Setenv(RunDirEnv, t.TempDir())
}

// deadPID starts and immediately reaps a child process, returning a PID
// that is guaranteed not to be alive but was, at some point, a real PID.
func deadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatalf("run throwaway process: %v", err)
	}
	return cmd.Process.Pid
}

func TestClaimFinalizeListDeregister(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("Claim(context.Background(), ) = %v, want success", err)
	}
	if err := Finalize(h, os.Getpid(), "/etc/qunerve/payment.yaml"); err != nil {
		t.Fatalf("Finalize() = %v, want success", err)
	}

	instances, err := List()
	if err != nil {
		t.Fatalf("List() = %v, want success", err)
	}
	if len(instances) != 1 {
		t.Fatalf("List() = %d instances, want 1", len(instances))
	}
	got := instances[0]
	if got.ID != "payment" || got.PID != os.Getpid() || got.ConfigPath != "/etc/qunerve/payment.yaml" || !got.Alive {
		t.Fatalf("List()[0] = %+v, want id=payment pid=%d config=/etc/qunerve/payment.yaml alive=true", got, os.Getpid())
	}

	if err := Deregister("payment"); err != nil {
		t.Fatalf("Deregister() = %v, want success", err)
	}
	instances, err = List()
	if err != nil {
		t.Fatalf("List() after Deregister = %v, want success", err)
	}
	if len(instances) != 0 {
		t.Fatalf("List() after Deregister = %d instances, want 0", len(instances))
	}
}

func TestClaimRejectsDuplicateWhileAlive(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("first Claim(context.Background(), ) = %v, want success", err)
	}
	if err := Finalize(h, os.Getpid(), "/etc/qunerve/payment.yaml"); err != nil {
		t.Fatalf("Finalize() = %v, want success", err)
	}

	if _, err := Claim(context.Background(), "payment"); err == nil {
		t.Fatal("second Claim(context.Background(), ) = nil, want ErrAlreadyRunning")
	} else if !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("second Claim(context.Background(), ) = %v, want ErrAlreadyRunning", err)
	}
}

func TestClaimReclaimsDeadInstance(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("first Claim(context.Background(), ) = %v, want success", err)
	}
	if err := Finalize(h, deadPID(t), "/etc/qunerve/payment.yaml"); err != nil {
		t.Fatalf("Finalize() = %v, want success", err)
	}

	// The instance is tracked but not alive; claiming the same id again
	// must succeed without requiring a manual Deregister/rm first.
	h2, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("Claim(context.Background(), ) over a dead instance = %v, want success (auto-reclaim)", err)
	}
	if err := Finalize(h2, os.Getpid(), "/etc/qunerve/payment.yaml"); err != nil {
		t.Fatalf("Finalize() after reclaim = %v, want success", err)
	}

	got, err := Get("payment")
	if err != nil {
		t.Fatalf("Get() = %v, want success", err)
	}
	if got.PID != os.Getpid() || !got.Alive {
		t.Fatalf("Get() = %+v, want the reclaiming process's own pid, alive", got)
	}
}

// TestClaimRefusesOverAMalformedPIDFileRatherThanReclaiming is the
// regression for aliveInDir folding every read error into "not alive":
// a corrupted pid file (not "absent" — the claim directory and a pid
// file both exist, but its content is not a valid integer) must not be
// silently treated as a stale, reclaimable claim. If the registration
// this file actually belongs to is a genuinely running broker, silently
// reclaiming it would let a second instance start behind its back.
func TestClaimRefusesOverAMalformedPIDFileRatherThanReclaiming(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("Claim(context.Background(), ) = %v, want success", err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, pidFile), []byte("not-a-pid"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Claim(context.Background(), "payment"); err == nil || errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("Claim(context.Background(), ) over a malformed pid file = %v, want a corruption error (not success, and not ErrAlreadyRunning)", err)
	}

	// The claim must still be there afterward — Claim must not have
	// deleted it while refusing.
	if _, err := os.Stat(h.dir); err != nil {
		t.Fatalf("claim directory %s was removed despite Claim(context.Background(), ) refusing: %v", h.dir, err)
	}
}

// TestClaimBrokerTrustsHandshakeOverADeadPIDProbe is the regression for
// aliveInDir's other PID-probe direction: a signal-0 probe reading dead
// must not be trusted over a IdentityProbe handshake reading
// alive. A transient scheduling delay, a permission wrinkle, or any other
// reason signal 0 can misfire must never let a second `broker start`
// reclaim and start a genuine duplicate broker behind a still-running
// one's control socket. deadPID gives a PID guaranteed to fail the
// signal-0 probe; IdentityProbe is stubbed to report the
// registration as reachable anyway, simulating exactly that
// misfire — the control socket is still live and authoritative,
// regardless of what the probe said.
func TestClaimBrokerTrustsHandshakeOverADeadPIDProbe(t *testing.T) {
	setRunDir(t)

	h, _, err := ClaimBroker(context.Background(), "broker", nil)
	if err != nil {
		t.Fatalf("ClaimBroker(context.Background(), ) = %v, want success", err)
	}
	meta := BrokerMetadata{
		ProjectRoot: "/p", EffectiveConfigPath: "/p/.qunerve/run/broker-effective.conf",
		ControlSocketPath: "/p/.qunerve/run/broker.sock", ConfigDigest: "digest", DeploymentSecurityIdentity: "none",
	}
	if err := FinalizeBroker(h, deadPID(t), meta); err != nil {
		t.Fatalf("FinalizeBroker() = %v, want success", err)
	}

	probe := func(ctx context.Context, in Instance) (bool, error) { return true, nil }

	if _, _, err := ClaimBroker(context.Background(), "broker", probe); !errors.Is(err, ErrAlreadyRunning) {
		t.Fatalf("ClaimBroker(context.Background(), ) over a dead-probe-but-handshake-alive registration = %v, want ErrAlreadyRunning", err)
	}
}

func TestListSkipsUnfinalizedClaim(t *testing.T) {
	setRunDir(t)

	if _, err := Claim(context.Background(), "payment"); err != nil {
		t.Fatalf("Claim(context.Background(), ) = %v, want success", err)
	}
	// Finalize deliberately not called: this directory has no pid file yet.

	instances, err := List()
	if err != nil {
		t.Fatalf("List() = %v, want success", err)
	}
	if len(instances) != 0 {
		t.Fatalf("List() = %d instances, want 0 (unfinalized claim should not be reported)", len(instances))
	}
}

func TestAbandonRemovesClaim(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("Claim(context.Background(), ) = %v, want success", err)
	}
	if err := Abandon(h); err != nil {
		t.Fatalf("Abandon() = %v, want success", err)
	}
	if _, err := os.Stat(h.dir); !os.IsNotExist(err) {
		t.Fatalf("directory %s still exists after Abandon", h.dir)
	}

	// Abandon must free the id for a fresh Claim.
	if _, err := Claim(context.Background(), "payment"); err != nil {
		t.Fatalf("Claim(context.Background(), ) after Abandon = %v, want success", err)
	}
}

func TestGetUnknownInstance(t *testing.T) {
	setRunDir(t)

	_, err := Get("does-not-exist")
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get() = %v, want ErrNotFound", err)
	}
}

func TestDeregisterIfMatchesRemovesMatchingRegistration(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("Claim(context.Background(), ) = %v, want success", err)
	}
	if err := Finalize(h, os.Getpid(), "/etc/qunerve/payment.yaml"); err != nil {
		t.Fatalf("Finalize() = %v, want success", err)
	}

	if err := DeregisterIfMatches("payment", os.Getpid(), "/etc/qunerve/payment.yaml"); err != nil {
		t.Fatalf("DeregisterIfMatches() = %v, want success", err)
	}
	if _, err := Get("payment"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get() after DeregisterIfMatches = %v, want ErrNotFound", err)
	}
}

// TestDeregisterIfMatchesSkipsWrongPID and
// TestDeregisterIfMatchesSkipsWrongConfigPath prove the guard actually
// discriminates: a caller whose own identity no longer matches what is
// currently recorded — because a different process has since claimed and
// finalized the same id — must not remove it.
func TestDeregisterIfMatchesSkipsWrongPID(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("Claim(context.Background(), ) = %v, want success", err)
	}
	if err := Finalize(h, os.Getpid(), "/etc/qunerve/payment.yaml"); err != nil {
		t.Fatalf("Finalize() = %v, want success", err)
	}

	if err := DeregisterIfMatches("payment", os.Getpid()+1, "/etc/qunerve/payment.yaml"); err != nil {
		t.Fatalf("DeregisterIfMatches() = %v, want success (a no-op, not an error)", err)
	}
	if _, err := Get("payment"); err != nil {
		t.Fatalf("Get() after a PID-mismatched DeregisterIfMatches = %v, want the registration to still be there", err)
	}
}

func TestDeregisterIfMatchesSkipsWrongConfigPath(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("Claim(context.Background(), ) = %v, want success", err)
	}
	if err := Finalize(h, os.Getpid(), "/etc/qunerve/payment.yaml"); err != nil {
		t.Fatalf("Finalize() = %v, want success", err)
	}

	if err := DeregisterIfMatches("payment", os.Getpid(), "/etc/qunerve/someone-else.yaml"); err != nil {
		t.Fatalf("DeregisterIfMatches() = %v, want success (a no-op, not an error)", err)
	}
	if _, err := Get("payment"); err != nil {
		t.Fatalf("Get() after a config-mismatched DeregisterIfMatches = %v, want the registration to still be there", err)
	}
}

// TestDeregisterIfMatchesSkipsReplacedRegistration is the scenario the
// primitive exists for: a registration this caller once owned is gone and
// a different one has since been claimed and finalized under the same
// id — the same generic signal a completely different process would also
// produce. DeregisterIfMatches must leave it alone.
func TestDeregisterIfMatchesSkipsReplacedRegistration(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("Claim(context.Background(), ) = %v, want success", err)
	}
	if err := Finalize(h, os.Getpid(), "/etc/qunerve/ours.yaml"); err != nil {
		t.Fatalf("Finalize() = %v, want success", err)
	}
	if err := Deregister("payment"); err != nil {
		t.Fatalf("Deregister() = %v, want success", err)
	}

	replacement, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("Claim(context.Background(), ) (replacement) = %v, want success", err)
	}
	if err := Finalize(replacement, os.Getpid(), "/etc/qunerve/someone-elses.yaml"); err != nil {
		t.Fatalf("Finalize() (replacement) = %v, want success", err)
	}

	if err := DeregisterIfMatches("payment", os.Getpid(), "/etc/qunerve/ours.yaml"); err != nil {
		t.Fatalf("DeregisterIfMatches() = %v, want success (a no-op, not an error)", err)
	}
	if _, err := Get("payment"); err != nil {
		t.Fatal("DeregisterIfMatches deleted a replacement registration that was not its own")
	}
}

// TestDeregisterIfMatchesLaunchSkipsReplacementSharingPIDAndConfigPath is
// Finding 4's regression: a broker registration's effective-config path is
// the same fixed, project-relative location for every launch, and an OS can
// reuse a PID, so neither field can distinguish "the launch I started" from
// "a completely different launch that happens to share both." Only the
// launch identifier ClaimBroker mints fresh per claim episode can. Proves
// DeregisterIfMatchesLaunch refuses to delete a replacement in exactly the
// scenario where a PID+configPath comparison (the old DeregisterIfMatches)
// would have wrongly deleted it.
func TestDeregisterIfMatchesLaunchSkipsReplacementSharingPIDAndConfigPath(t *testing.T) {
	setRunDir(t)

	const configPath = "/etc/qunerve/broker.effective.yaml"
	completeMeta := func() BrokerMetadata {
		return BrokerMetadata{
			ProjectRoot: "/p", EffectiveConfigPath: configPath, ControlSocketPath: "/run/broker.sock",
			ConfigDigest: "digest", DeploymentSecurityIdentity: "none",
		}
	}

	h, ourLaunchID, err := ClaimBroker(context.Background(), "broker", nil)
	if err != nil {
		t.Fatalf("ClaimBroker(context.Background(), ) = %v, want success", err)
	}
	if err := FinalizeBroker(h, os.Getpid(), completeMeta()); err != nil {
		t.Fatalf("FinalizeBroker() = %v, want success", err)
	}
	if err := Deregister("broker"); err != nil {
		t.Fatalf("Deregister() = %v, want success", err)
	}

	replacement, replacementLaunchID, err := ClaimBroker(context.Background(), "broker", nil)
	if err != nil {
		t.Fatalf("ClaimBroker(context.Background(), ) (replacement) = %v, want success", err)
	}
	if replacementLaunchID == ourLaunchID {
		t.Fatal("ClaimBroker minted the same launch identifier twice; the scenario under test requires them to differ")
	}
	// Same PID (as if the OS reused it) and same config path (as every
	// launch of this project's broker records) as our own finalized
	// registration — the one pair DeregisterIfMatches alone would have
	// accepted as a match.
	if err := FinalizeBroker(replacement, os.Getpid(), completeMeta()); err != nil {
		t.Fatalf("FinalizeBroker() (replacement) = %v, want success", err)
	}

	if err := DeregisterIfMatchesLaunch("broker", os.Getpid(), ourLaunchID); err != nil {
		t.Fatalf("DeregisterIfMatchesLaunch() = %v, want success (a no-op, not an error)", err)
	}
	if _, err := Get("broker"); err != nil {
		t.Fatal("DeregisterIfMatchesLaunch deleted a replacement registration that merely shared a PID and config path")
	}
}

func TestDeregisterIfMatchesIsANoOpWhenAlreadyGone(t *testing.T) {
	setRunDir(t)

	if err := DeregisterIfMatches("payment", os.Getpid(), "/etc/qunerve/payment.yaml"); err != nil {
		t.Fatalf("DeregisterIfMatches() = %v, want success for an id that was never registered", err)
	}
}

// TestGetDistinguishesPendingFinalizationFromNotFound proves the two
// "nothing to return yet" cases are distinct sentinels: an id that was
// never claimed at all reports ErrNotFound, while one that was claimed
// but not yet finalized — a real, expected state during the gap between
// a parent's Claim and its later Finalize — reports ErrPendingFinalization
// instead.
func TestGetDistinguishesPendingFinalizationFromNotFound(t *testing.T) {
	setRunDir(t)

	if _, err := Get("never-claimed"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get() for an id that was never claimed = %v, want ErrNotFound", err)
	}

	if _, err := Claim(context.Background(), "claimed-not-finalized"); err != nil {
		t.Fatalf("Claim(context.Background(), ) = %v, want success", err)
	}
	_, err := Get("claimed-not-finalized")
	if !errors.Is(err, ErrPendingFinalization) {
		t.Fatalf("Get() for a claimed-but-unfinalized id = %v, want ErrPendingFinalization", err)
	}
	if errors.Is(err, ErrNotFound) {
		t.Fatalf("Get() for a claimed-but-unfinalized id also satisfies ErrNotFound; the two must be distinct sentinels")
	}
}

// TestGetReturnsCorruptionAsItsOwnErrorNotErrNotFound proves a genuinely
// corrupt registration — a pid file that exists but does not parse — is
// not folded into ErrNotFound: a caller polling for a registration
// (internal/broker's waitForPendingRegistration) must not silently retry
// corruption away as though it were merely "not registered yet."
func TestGetReturnsCorruptionAsItsOwnErrorNotErrNotFound(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("Claim(context.Background(), ) = %v, want success", err)
	}
	if err := os.WriteFile(filepath.Join(h.dir, "pid"), []byte("not-a-pid"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = Get("payment")
	if err == nil {
		t.Fatal("Get() = nil, want an error for a corrupt pid file")
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrPendingFinalization) {
		t.Fatalf("Get() for a corrupt pid file = %v, want neither ErrNotFound nor ErrPendingFinalization", err)
	}
}

// TestGetRefusesAFinalizedBrokerRegistrationMissingATypedField is the
// non-blocker regression for validateComplete: FinalizeBroker's own
// locked critical section writes every typed field (launch identifier,
// project root, control-socket path, config digest, deployment security
// identity) together, atomically, alongside pid — so a finalized
// KindBroker registration missing one can only mean corruption after the
// fact (a partial disk write, manual tampering), never a legitimate
// state. FinalizeBroker itself now refuses incomplete metadata before
// writing anything (BrokerMetadata.validate), so the only way this state
// can arise at all is a typed-field file disappearing from an otherwise
// genuinely complete, finalized registration — reproduced here by
// removing one directly, standing in for that disk-level corruption. Get
// must report that as its own error rather than silently reporting the
// missing field as an empty string.
func TestGetRefusesAFinalizedBrokerRegistrationMissingATypedField(t *testing.T) {
	setRunDir(t)

	h, _, err := ClaimBroker(context.Background(), "broker", nil)
	if err != nil {
		t.Fatalf("ClaimBroker(context.Background(), ) = %v, want success", err)
	}
	meta := BrokerMetadata{
		ProjectRoot:                "/proj",
		EffectiveConfigPath:        "/proj/.qunerve/run/broker-effective.conf",
		ControlSocketPath:          "/proj/.qunerve/run/broker.sock",
		ConfigDigest:               "sha256:abc",
		DeploymentSecurityIdentity: "none",
	}
	if err := FinalizeBroker(h, os.Getpid(), meta); err != nil {
		t.Fatalf("FinalizeBroker() = %v, want success", err)
	}

	// Simulates corruption discovered after a genuinely complete
	// finalize: the deployment-security-identity file disappearing from
	// disk on its own, which nothing in this package's own write path can
	// produce.
	if err := os.Remove(filepath.Join(h.dir, deploymentSecurityIdentityFile)); err != nil {
		t.Fatal(err)
	}

	_, err = Get("broker")
	if err == nil {
		t.Fatal("Get() = nil, want an error for a broker registration missing a typed field")
	}
	if !strings.Contains(err.Error(), "deployment security identity") {
		t.Fatalf("Get() error = %v, want it to name the missing field (deployment security identity)", err)
	}
}

// TestFinalizeBrokerRefusesIncompleteMetadataBeforeWritingAnything is
// FinalizeBroker's own regression for BrokerMetadata.validate: an
// incomplete caller argument must be refused before anything is written
// to disk at all — not written and only later discovered as apparent
// corruption when Get re-reads it. Proven here by finalizing with a
// field missing and then confirming Get still reports the registration
// as pending finalization (ErrPendingFinalization, the same state before
// FinalizeBroker was ever called), not present-but-incomplete.
func TestFinalizeBrokerRefusesIncompleteMetadataBeforeWritingAnything(t *testing.T) {
	setRunDir(t)

	h, _, err := ClaimBroker(context.Background(), "broker", nil)
	if err != nil {
		t.Fatalf("ClaimBroker(context.Background(), ) = %v, want success", err)
	}
	meta := BrokerMetadata{
		ProjectRoot:         "/proj",
		EffectiveConfigPath: "/proj/.qunerve/run/broker-effective.conf",
		ControlSocketPath:   "/proj/.qunerve/run/broker.sock",
		ConfigDigest:        "sha256:abc",
		// DeploymentSecurityIdentity deliberately left unset.
	}
	if err := FinalizeBroker(h, os.Getpid(), meta); !errors.Is(err, ErrIncompleteBrokerMetadata) {
		t.Fatalf("FinalizeBroker() with incomplete metadata = %v, want ErrIncompleteBrokerMetadata", err)
	}

	_, err = Get("broker")
	if !errors.Is(err, ErrPendingFinalization) {
		t.Fatalf("Get() after a refused FinalizeBroker = %v, want ErrPendingFinalization (nothing should have been written)", err)
	}
}

// TestConcurrentDeregisterIfMatchesNeverDeletesAReplacement is the
// regression for the cross-process TOCTOU DeregisterIfMatches exists to
// close: one goroutine calls DeregisterIfMatches against an
// already-superseded identity while a second, concurrently, deregisters
// the original registration and claims/finalizes a genuine replacement
// under the same id. Because withLock opens a fresh file descriptor on
// every call, flock's exclusivity — which is per open file description,
// not per process — serializes these two goroutines exactly the way it
// would serialize two independent OS processes; nothing about this test
// depends on both racers living in the same process. Whichever goroutine
// the lock admits first, the end state must be internally consistent:
// the replacement, once finalized, must never be the one deleted.
func TestConcurrentDeregisterIfMatchesNeverDeletesAReplacement(t *testing.T) {
	setRunDir(t)

	const rounds = 300
	for r := 0; r < rounds; r++ {
		h, err := Claim(context.Background(), "contended")
		if err != nil {
			t.Fatalf("round %d: Claim(context.Background(), ) = %v, want success", r, err)
		}
		ourPID, ourConfig := 10000+r, fmt.Sprintf("/etc/qunerve/round-%d-ours.yaml", r)
		if err := Finalize(h, ourPID, ourConfig); err != nil {
			t.Fatalf("round %d: Finalize() = %v, want success", r, err)
		}
		replacementPID, replacementConfig := 20000+r, fmt.Sprintf("/etc/qunerve/round-%d-replacement.yaml", r)

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			DeregisterIfMatches("contended", ourPID, ourConfig) //nolint:errcheck
		}()
		go func() {
			defer wg.Done()
			if err := Deregister("contended"); err != nil {
				return
			}
			replacementHandle, err := Claim(context.Background(), "contended")
			if err != nil {
				return
			}
			Finalize(replacementHandle, replacementPID, replacementConfig) //nolint:errcheck
		}()
		wg.Wait()

		got, err := Get("contended")
		if err != nil {
			t.Fatalf("round %d: Get() = %v, want the replacement registration to be present", r, err)
		}
		if got.PID != replacementPID || got.ConfigPath != replacementConfig {
			t.Fatalf("round %d: Get() = %+v, want the replacement identity {PID:%d ConfigPath:%s} — "+
				"the stale-identity DeregisterIfMatches call deleted a genuine replacement instead of leaving it alone",
				r, got, replacementPID, replacementConfig)
		}
		if err := Deregister("contended"); err != nil {
			t.Fatalf("round %d: cleanup Deregister() = %v", r, err)
		}
	}
}

// TestClaimTokenPreventsFinalizingASupersededGeneration is the
// deterministic regression for the claim-generation race: two callers
// claim the same id before either finalizes — the second Claim reclaims
// the first's directory, since an unfinalized claim looks exactly like a
// dead instance's leftover state — and only the generation that is still
// current when Finalize runs may actually take effect. No goroutines or
// real timing are needed: Claim releases its lock as soon as it returns
// (Finalize is a separate, later call), so this sequence is entirely
// reproducible with two ordinary, sequential calls.
func TestClaimTokenPreventsFinalizingASupersededGeneration(t *testing.T) {
	setRunDir(t)

	first, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("first Claim(context.Background(), ) = %v, want success", err)
	}

	// Reclaims the same directory out from under the first, still
	// unfinalized claim — exactly as Claim's own doc comment says an
	// unfinalized directory may legitimately be reclaimed.
	second, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("second Claim(context.Background(), ) = %v, want success (reclaiming an unfinalized directory)", err)
	}

	// The first Handle's generation no longer exists on disk; Finalize
	// must refuse it rather than writing into the second claim's
	// directory.
	if err := Finalize(first, os.Getpid(), "/etc/qunerve/first.yaml"); !errors.Is(err, ErrClaimSuperseded) {
		t.Fatalf("Finalize(first) = %v, want ErrClaimSuperseded", err)
	}

	// The second, still-current claim must finalize normally.
	if err := Finalize(second, os.Getpid(), "/etc/qunerve/second.yaml"); err != nil {
		t.Fatalf("Finalize(second) = %v, want success", err)
	}

	got, err := Get("payment")
	if err != nil {
		t.Fatalf("Get() = %v, want success", err)
	}
	if got.ConfigPath != "/etc/qunerve/second.yaml" {
		t.Fatalf("Get().ConfigPath = %q, want %q — the superseded first generation must not have applied",
			got.ConfigPath, "/etc/qunerve/second.yaml")
	}
}

// TestAbandonRefusesToRemoveASupersededGeneration is Abandon's half of
// the same regression: releasing a claim that turned out to have already
// been superseded must not delete the replacement that superseded it.
func TestAbandonRefusesToRemoveASupersededGeneration(t *testing.T) {
	setRunDir(t)

	first, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("first Claim(context.Background(), ) = %v, want success", err)
	}
	second, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("second Claim(context.Background(), ) = %v, want success", err)
	}
	if err := Finalize(second, os.Getpid(), "/etc/qunerve/second.yaml"); err != nil {
		t.Fatalf("Finalize(second) = %v, want success", err)
	}

	if err := Abandon(first); err != nil {
		t.Fatalf("Abandon(first) = %v, want a silent no-op, not an error", err)
	}
	if _, err := Get("payment"); err != nil {
		t.Fatal("Abandon(first) deleted the second, superseded generation's live registration")
	}
}

func TestLogFilePath(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("Claim(context.Background(), ) = %v, want success", err)
	}
	want := filepath.Join(h.dir, "log")
	if got := h.LogFilePath(); got != want {
		t.Fatalf("LogFilePath() = %q, want %q", got, want)
	}
}

func TestInvalidInstanceIDsAreRejected(t *testing.T) {
	setRunDir(t)

	for _, id := range []string{"", ".", "..", "a/b", "../escape", "/etc/passwd"} {
		t.Run(id, func(t *testing.T) {
			if _, err := Claim(context.Background(), id); err == nil {
				t.Fatalf("Claim(context.Background(), %q) = nil, want an error rejecting this id", id)
			}
			if _, err := Get(id); err == nil {
				t.Fatalf("Get(%q) = nil, want an error rejecting this id", id)
			}
			if err := Deregister(id); err == nil {
				t.Fatalf("Deregister(%q) = nil, want an error rejecting this id", id)
			}
		})
	}
}

// TestClaimDotDoesNotDeleteTheRunDirectory is the regression for the
// sharpest edge of unvalidated ids: filepath.Join(base, ".") collapses to
// base itself, so — before id validation rejected "." outright — Claim(context.Background(), ".")
// would treat the run directory's own already-existing self as an
// unfinalized, reclaimable claim and delete it, taking every other
// tracked instance's state down with it.
func TestClaimDotDoesNotDeleteTheRunDirectory(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "payment")
	if err != nil {
		t.Fatalf("Claim(context.Background(), ) = %v, want success", err)
	}
	if err := Finalize(h, os.Getpid(), "/etc/qunerve/payment.yaml"); err != nil {
		t.Fatalf("Finalize() = %v, want success", err)
	}

	if _, err := Claim(context.Background(), "."); err == nil {
		t.Fatal(`Claim(context.Background(), ".") = nil, want it rejected`)
	}

	if _, err := Get("payment"); err != nil {
		t.Fatalf("Get(\"payment\") after Claim(context.Background(), \".\") = %v, want the unrelated instance to still be tracked", err)
	}
}

// TestClaimBrokerFinalizeBrokerPopulatesTypedFields proves ClaimBroker and
// FinalizeBroker actually record Kind, LaunchIdentifier, and ProjectRoot —
// not merely that they return success — and that ConfigPath still carries
// the effective config path exactly as an ordinary Finalize call would.
func TestClaimBrokerFinalizeBrokerPopulatesTypedFields(t *testing.T) {
	setRunDir(t)

	h, launchID, err := ClaimBroker(context.Background(), "broker", nil)
	if err != nil {
		t.Fatalf("ClaimBroker(context.Background(), ) = %v, want success", err)
	}
	if launchID == "" {
		t.Fatal("ClaimBroker(context.Background(), ) minted an empty launch identifier")
	}
	meta := BrokerMetadata{
		ProjectRoot:                "/proj",
		EffectiveConfigPath:        "/proj/.qunerve/run/broker-effective.conf",
		ControlSocketPath:          "/proj/.qunerve/run/broker.sock",
		ConfigDigest:               "sha256:abc",
		DeploymentSecurityIdentity: "none",
		LogPath:                    "/proj/.qunerve/broker/broker.log",
	}
	if err := FinalizeBroker(h, os.Getpid(), meta); err != nil {
		t.Fatalf("FinalizeBroker() = %v, want success", err)
	}

	got, err := Get("broker")
	if err != nil {
		t.Fatalf("Get() = %v, want success", err)
	}
	if got.Kind != KindBroker {
		t.Errorf("Kind = %q, want %q", got.Kind, KindBroker)
	}
	if got.LaunchIdentifier != launchID {
		t.Errorf("LaunchIdentifier = %q, want the identifier ClaimBroker minted (%q)", got.LaunchIdentifier, launchID)
	}
	if got.ProjectRoot != meta.ProjectRoot {
		t.Errorf("ProjectRoot = %q, want %q", got.ProjectRoot, meta.ProjectRoot)
	}
	if got.ConfigPath != meta.EffectiveConfigPath {
		t.Errorf("ConfigPath = %q, want the effective config path", got.ConfigPath)
	}
	if got.ControlSocketPath != meta.ControlSocketPath {
		t.Errorf("ControlSocketPath = %q, want %q", got.ControlSocketPath, meta.ControlSocketPath)
	}
	if got.ConfigDigest != meta.ConfigDigest {
		t.Errorf("ConfigDigest = %q, want %q", got.ConfigDigest, meta.ConfigDigest)
	}
	if got.DeploymentSecurityIdentity != meta.DeploymentSecurityIdentity {
		t.Errorf("DeploymentSecurityIdentity = %q, want %q", got.DeploymentSecurityIdentity, meta.DeploymentSecurityIdentity)
	}
	if got.LogPath != meta.LogPath {
		t.Errorf("LogPath = %q, want the recorded broker log path %q, not cliprocess's own generic log file", got.LogPath, meta.LogPath)
	}
	if got.PID != os.Getpid() || !got.Alive {
		t.Errorf("PID/Alive = %d/%v, want this process's own pid, alive", got.PID, got.Alive)
	}
}

// TestClaimBrokerMintsADistinctIdentifierPerEpisode proves each
// ClaimBroker call mints its own launch identifier — the value a broker
// child's registration match check treats as unforgeable proof of which
// specific claim episode started it — rather than a fixed or
// predictable one two different episodes could share.
func TestClaimBrokerMintsADistinctIdentifierPerEpisode(t *testing.T) {
	setRunDir(t)

	_, id1, err := ClaimBroker(context.Background(), "broker-a", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, id2, err := ClaimBroker(context.Background(), "broker-b", nil)
	if err != nil {
		t.Fatal(err)
	}
	if id1 == id2 {
		t.Fatalf("two ClaimBroker calls minted the same launch identifier %q", id1)
	}
}

// TestGetOnUntypedRegistrationLeavesTypedFieldsEmpty proves an ordinary
// Claim/Finalize registration (e.g. a sidecar) is not accidentally
// reported as a broker registration — Kind, LaunchIdentifier, and
// ProjectRoot must stay empty for it, since readTypedFields must not
// invent values for files an untyped registration never wrote.
func TestGetOnUntypedRegistrationLeavesTypedFieldsEmpty(t *testing.T) {
	setRunDir(t)

	h, err := Claim(context.Background(), "sidecar")
	if err != nil {
		t.Fatal(err)
	}
	if err := Finalize(h, os.Getpid(), "/etc/qunerve/sidecar.yaml"); err != nil {
		t.Fatal(err)
	}

	got, err := Get("sidecar")
	if err != nil {
		t.Fatal(err)
	}
	if got.Kind != "" || got.LaunchIdentifier != "" || got.ProjectRoot != "" {
		t.Fatalf("untyped registration reported typed fields = %+v, want all empty", got)
	}
}

// TestFinalizeBrokerFailsAfterSupersededClaim proves FinalizeBroker shares
// Finalize's claim-token check: a Handle from a claim episode a later
// Claim/ClaimBroker has already reclaimed must not be able to finalize
// into that later episode's directory.
func TestFinalizeBrokerFailsAfterSupersededClaim(t *testing.T) {
	setRunDir(t)

	h, _, err := ClaimBroker(context.Background(), "broker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Reclaim: the first claim's directory exists but was never finalized,
	// so ClaimBroker permits a second claim for the same id to reclaim it.
	if _, _, err := ClaimBroker(context.Background(), "broker", nil); err != nil {
		t.Fatalf("second ClaimBroker(context.Background(), ) (reclaim) = %v, want success", err)
	}

	meta := BrokerMetadata{
		ProjectRoot: "/proj", EffectiveConfigPath: "/effective.conf", ControlSocketPath: "/proj/.qunerve/run/broker.sock",
		ConfigDigest: "sha256:abc", DeploymentSecurityIdentity: "none",
	}
	if err := FinalizeBroker(h, os.Getpid(), meta); !errors.Is(err, ErrClaimSuperseded) {
		t.Fatalf("FinalizeBroker() with a superseded handle = %v, want ErrClaimSuperseded", err)
	}
}
