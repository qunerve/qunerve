package workspace

import (
	"bytes"
	"crypto/tls"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/qunerve/qunerve/internal/security/layout"
)

func TestReissueCertificateReplacesOnlyTheKeypair(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()

	before := readKeypair(t, dep.BrokerKeypair())
	otherFiles := map[string][]byte{
		dep.TrustCA():                    mustRead(t, dep.TrustCA()),
		dep.TrustPeeringCA():             mustRead(t, dep.TrustPeeringCA()),
		dep.TrustBadgeSigningPub():       mustRead(t, dep.TrustBadgeSigningPub()),
		dep.BootstrapCreds():             mustRead(t, dep.BootstrapCreds()),
		dep.BrokerOperatorJWT():          mustRead(t, dep.BrokerOperatorJWT()),
		dom.Paths().Authority().CACert(): mustRead(t, dom.Paths().Authority().CACert()),
	}

	if err := ReissueCertificate(dom); err != nil {
		t.Fatalf("ReissueCertificate: %v", err)
	}

	after := readKeypair(t, dep.BrokerKeypair())
	if bytes.Equal(before.cert, after.cert) || bytes.Equal(before.key, after.key) {
		t.Error("reissue did not actually replace the keypair")
	}
	// The new pair must be usable together.
	if _, err := tls.X509KeyPair(after.cert, after.key); err != nil {
		t.Errorf("reissued certificate and key do not form a valid pair: %v", err)
	}

	for path, want := range otherFiles {
		got := mustRead(t, path)
		if !bytes.Equal(want, got) {
			t.Errorf("reissue modified %s, which is outside its blast radius", path)
		}
	}
	if _, err := os.Stat(dep.BrokerKeypairPrevious().Dir()); err == nil {
		t.Error("keypair.previous/ was left behind after a clean reissue")
	}
	if _, err := os.Stat(dep.BrokerKeypairStaged().Dir()); err == nil {
		t.Error("keypair.staged/ was left behind after a clean reissue")
	}
}

// The core safeguard: interrupting the swap at any of the four steps must
// never leave a keypair/ holding a certificate and key that disagree, and the
// next writing command must recover a working broker either way.
func TestCertificateSwapSurvivesInterruptionAtEveryStep(t *testing.T) {
	for _, step := range []string{
		"after staging, before first rename",
		"after live->previous, before staged->live",
		"after staged->live, before removing previous",
	} {
		t.Run(step, func(t *testing.T) {
			dom := openDomain(t, DefaultPolicy())
			dep := dom.Paths().Deployment()

			auth, err := loadCertAuthority(dom)
			if err != nil {
				t.Fatal(err)
			}
			certPEM, keyPEM, err := auth.IssueServerCertificate(dom.CertificateSANs)
			if err != nil {
				t.Fatal(err)
			}

			simulateInterruptedSwap(t, dep, certPEM, keyPEM, step)

			// Whatever state was simulated, the domain must still open and
			// recovery must leave keypair/ holding a matching, usable pair.
			recovered, err := OpenForWriting(dom.Paths().Root())
			if err != nil {
				t.Fatalf("OpenForWriting after interruption: %v", err)
			}
			pair := readKeypair(t, recovered.Paths().Deployment().BrokerKeypair())
			if _, err := tls.X509KeyPair(pair.cert, pair.key); err != nil {
				t.Fatalf("recovered keypair does not form a valid pair: %v", err)
			}
			if _, err := os.Stat(dep.BrokerKeypairPrevious().Dir()); err == nil {
				t.Error("keypair.previous/ still present after recovery")
			}
			if _, err := os.Stat(dep.BrokerKeypairStaged().Dir()); err == nil {
				t.Error("keypair.staged/ still present after recovery")
			}
		})
	}
}

// security status must never perform recovery itself — that is a write, and
// status's whole value is being safe to run against a domain a writing
// command would refuse to touch.
func TestStatusNeverPerformsRecovery(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()

	// Simulate the interruption between the two renames: keypair/ absent,
	// keypair.previous/ holding the last intact pair.
	if err := os.Rename(dep.BrokerKeypair().Dir(), dep.BrokerKeypairPrevious().Dir()); err != nil {
		t.Fatal(err)
	}

	report, err := Diagnose(dom.Paths().Root())
	if err != nil {
		t.Fatalf("Diagnose: %v", err)
	}
	if !report.KeypairPreviousPresent {
		t.Error("Diagnose did not report the leftover keypair.previous/")
	}
	if _, err := os.Stat(dep.BrokerKeypair().Dir()); err == nil {
		t.Fatal("Diagnose recovered the keypair — status must be strictly read-only")
	}
	if _, err := os.Stat(dep.BrokerKeypairPrevious().Dir()); err != nil {
		t.Fatal("Diagnose removed keypair.previous/ — status must be strictly read-only")
	}
}

func TestCertReissueNeverLoadsAccountOrOperatorSeed(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	auth := dom.Paths().Authority()
	for _, path := range []string{auth.OperatorSeed(), auth.AccountSeed(), auth.BadgeSigningKey()} {
		if err := os.Chmod(path, 0o000); err != nil {
			t.Skipf("cannot restrict permissions on this platform: %v", err)
		}
		defer os.Chmod(path, 0o600)
	}
	if err := ReissueCertificate(dom); err != nil {
		t.Fatalf("ReissueCertificate failed with operator/account/signing key unreadable: %v", err)
	}
}

type keypairFiles struct{ cert, key []byte }

func readKeypair(t *testing.T, kp layout.Keypair) keypairFiles {
	t.Helper()
	return keypairFiles{cert: mustRead(t, kp.Cert()), key: mustRead(t, kp.Key())}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

// simulateInterruptedSwap drives the tree into the on-disk state a crash at
// the named point in swapKeypair would leave, without going through
// swapKeypair itself — so the test observes recovery, not the happy path.
func simulateInterruptedSwap(t *testing.T, dep layout.Deployment, certPEM, keyPEM []byte, step string) {
	t.Helper()
	staged := dep.BrokerKeypairStaged()
	live := dep.BrokerKeypair()
	previous := dep.BrokerKeypairPrevious()

	if err := mkdirAll(staged.Dir()); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(staged.Cert(), certPEM, layout.PublicFileMode); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(staged.Key(), keyPEM, layout.SecretFileMode); err != nil {
		t.Fatal(err)
	}

	switch step {
	case "after staging, before first rename":
		// keypair.staged/ holds the new pair; keypair/ still holds the old
		// one. Recovery must discard the staged directory and leave the
		// original pair in place.
		return
	case "after live->previous, before staged->live":
		if err := os.Rename(live.Dir(), previous.Dir()); err != nil {
			t.Fatal(err)
		}
	case "after staged->live, before removing previous":
		if err := os.Rename(live.Dir(), previous.Dir()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(staged.Dir(), live.Dir()); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown step %q", step)
	}
}

// --- Validate-before-delete / validate-before-restore -----------------------

// A previous/ that is itself invalid must not be promoted just because
// keypair/ happens to be missing. In conservative mode the domain is left
// as-is with an actionable error rather than silently made worse.
func TestRecoveryConservativeRefusesToRestoreAnInvalidPrevious(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()

	// Corrupt the pair, then move it into keypair.previous/ with keypair/
	// absent — the exact state recovery must refuse to trust.
	corruptKeypair(t, dep.BrokerKeypair())
	if err := os.Rename(dep.BrokerKeypair().Dir(), dep.BrokerKeypairPrevious().Dir()); err != nil {
		t.Fatal(err)
	}

	err := recoverKeypair(dep, false)
	if !errors.Is(err, ErrKeypairInvalid) {
		t.Fatalf("err = %v, want ErrKeypairInvalid", err)
	}
	if !strings.Contains(err.Error(), "cannot recover") {
		t.Errorf("error does not explain that recovery is impossible: %v", err)
	}
	// Nothing was promoted: keypair/ is still absent, previous/ untouched.
	if _, statErr := os.Stat(dep.BrokerKeypair().Dir()); statErr == nil {
		t.Error("an invalid previous/ was promoted to live")
	}
	if _, statErr := os.Stat(dep.BrokerKeypairPrevious().Dir()); statErr != nil {
		t.Error("previous/ was removed despite being the only candidate")
	}
}

// The key safeguard this correction adds: a verified previous/ is restored
// over an invalid live/ unconditionally — this is using known-good material
// to replace known-bad material, which needs no special license and must not
// dead-end in an error that only names a command which would hit the exact
// same refusal.
func TestRecoveryRestoresValidPreviousWhenLiveIsInvalid(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()

	goodCert := mustRead(t, dep.BrokerKeypair().Cert())
	goodKey := mustRead(t, dep.BrokerKeypair().Key())

	if err := mkdirAll(dep.BrokerKeypairPrevious().Dir()); err != nil {
		t.Fatal(err)
	}
	copyFile(t, dep.BrokerKeypair().Cert(), dep.BrokerKeypairPrevious().Cert())
	copyFile(t, dep.BrokerKeypair().Key(), dep.BrokerKeypairPrevious().Key())
	corruptKeypair(t, dep.BrokerKeypair())

	// Conservative mode (false) is what OpenForWriting uses; the restore
	// happens the same way regardless, since it is not the destructive
	// branch repair mode gates — checked directly rather than in a loop
	// since the state is consumed by the first call.
	if err := recoverKeypair(dep, false); err != nil {
		t.Fatalf("recoverKeypair(false): %v, want a successful restore", err)
	}
	if _, statErr := os.Stat(dep.BrokerKeypairPrevious().Dir()); statErr == nil {
		t.Error("previous/ was not consumed by the restore")
	}
	gotCert := mustRead(t, dep.BrokerKeypair().Cert())
	gotKey := mustRead(t, dep.BrokerKeypair().Key())
	if !bytes.Equal(gotCert, goodCert) || !bytes.Equal(gotKey, goodKey) {
		t.Error("live/ does not hold the restored pair")
	}
	if err := verifyServerKeypair(dep.BrokerKeypair(), dep.TrustCA()); err != nil {
		t.Errorf("restored keypair does not verify: %v", err)
	}
}

// Neither candidate is valid and repair is not permitted: the domain is left
// untouched, both directories preserved for inspection, and the error names
// the one command that can actually help.
func TestRecoveryConservativeRefusesWhenNeitherCandidateIsValid(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()

	corruptKeypair(t, dep.BrokerKeypair())
	if err := mkdirAll(dep.BrokerKeypairPrevious().Dir()); err != nil {
		t.Fatal(err)
	}
	corruptKeypair(t, dep.BrokerKeypairPrevious())

	err := recoverKeypair(dep, false)
	if !errors.Is(err, ErrKeypairInvalid) {
		t.Fatalf("err = %v, want ErrKeypairInvalid", err)
	}
	if !strings.Contains(err.Error(), "cert reissue") {
		t.Errorf("error does not name the command that can repair this: %v", err)
	}
	if _, statErr := os.Stat(dep.BrokerKeypair().Dir()); statErr != nil {
		t.Error("keypair/ was removed despite conservative mode")
	}
	if _, statErr := os.Stat(dep.BrokerKeypairPrevious().Dir()); statErr != nil {
		t.Error("keypair.previous/ was removed despite conservative mode")
	}
}

// The deliberate repair path: ReissueCertificate must succeed even when
// neither keypair/ nor keypair.previous/ verifies, and it must leave the
// domain with exactly one valid live keypair and no leftovers — this is what
// makes `security cert reissue` an actual way out of the state every other
// writing command refuses to touch.
func TestReissueCertificateRepairsWhenNeitherCandidateIsValid(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()

	corruptKeypair(t, dep.BrokerKeypair())
	if err := mkdirAll(dep.BrokerKeypairPrevious().Dir()); err != nil {
		t.Fatal(err)
	}
	corruptKeypair(t, dep.BrokerKeypairPrevious())

	// Confirm the deadlock this correction closes: OpenForWriting's
	// conservative recovery refuses here, so the fix must not depend on it.
	if _, err := OpenForWriting(dom.Paths().Root()); !errors.Is(err, ErrKeypairInvalid) {
		t.Fatalf("test setup: OpenForWriting err = %v, want ErrKeypairInvalid (both candidates are corrupted)", err)
	}

	reopened, err := Open(dom.Paths().Root())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := ReissueCertificate(reopened); err != nil {
		t.Fatalf("ReissueCertificate did not repair an unrepairable-by-recovery domain: %v", err)
	}

	if err := verifyServerKeypair(dep.BrokerKeypair(), dep.TrustCA()); err != nil {
		t.Errorf("repaired keypair does not verify: %v", err)
	}
	if _, statErr := os.Stat(dep.BrokerKeypairPrevious().Dir()); statErr == nil {
		t.Error("keypair.previous/ was left behind after repair")
	}
	if _, statErr := os.Stat(dep.BrokerKeypairStaged().Dir()); statErr == nil {
		t.Error("keypair.staged/ was left behind after repair")
	}

	// The domain is fully usable again through the normal, conservative path.
	if _, err := OpenForWriting(dom.Paths().Root()); err != nil {
		t.Fatalf("OpenForWriting after repair: %v", err)
	}
}

// The non-destructive recovery path — a valid previous/ restored over an
// invalid live/ — must also work when driven through the full
// ReissueCertificate call, which always ends by generating a fresh pair
// rather than merely leaving the restored one in place.
func TestReissueCertificateRepairsWhenPreviousIsValid(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()

	if err := mkdirAll(dep.BrokerKeypairPrevious().Dir()); err != nil {
		t.Fatal(err)
	}
	copyFile(t, dep.BrokerKeypair().Cert(), dep.BrokerKeypairPrevious().Cert())
	copyFile(t, dep.BrokerKeypair().Key(), dep.BrokerKeypairPrevious().Key())
	corruptKeypair(t, dep.BrokerKeypair())

	reopened, err := Open(dom.Paths().Root())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := ReissueCertificate(reopened); err != nil {
		t.Fatalf("ReissueCertificate: %v", err)
	}

	if err := verifyServerKeypair(dep.BrokerKeypair(), dep.TrustCA()); err != nil {
		t.Errorf("resulting keypair does not verify: %v", err)
	}
	if _, statErr := os.Stat(dep.BrokerKeypairPrevious().Dir()); statErr == nil {
		t.Error("keypair.previous/ was left behind")
	}
	if _, statErr := os.Stat(dep.BrokerKeypairStaged().Dir()); statErr == nil {
		t.Error("keypair.staged/ was left behind")
	}
}

// Permission-denied and similar Stat failures must surface as errors, not be
// folded silently into "does not exist".
func TestRecoverySurfacesStatErrorsOtherThanNotExist(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()

	parent := dep.BrokerDir()
	if err := os.Chmod(parent, 0o000); err != nil {
		t.Skipf("cannot restrict permissions on this platform: %v", err)
	}
	defer os.Chmod(parent, 0o700)

	if err := recoverKeypair(dep, false); err == nil {
		t.Fatal("recoverKeypair silently ignored a Stat failure on an inaccessible directory")
	}
}

// --- Staged-pair validation before promotion --------------------------------

// swapKeypair must never promote a pair that does not itself pass
// verification, regardless of where it came from.
func TestSwapKeypairRefusesToPromoteAnInvalidPair(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()
	before := readKeypair(t, dep.BrokerKeypair())

	err := swapKeypair(dep, []byte("not a certificate"), []byte("not a key"))
	if !errors.Is(err, ErrKeypairInvalid) {
		t.Fatalf("err = %v, want ErrKeypairInvalid", err)
	}

	// The original keypair must be completely untouched — an invalid pair
	// must never reach the point of being renamed into place.
	after := readKeypair(t, dep.BrokerKeypair())
	if !bytes.Equal(before.cert, after.cert) || !bytes.Equal(before.key, after.key) {
		t.Error("swapKeypair modified the live keypair despite rejecting the new pair")
	}
	if _, statErr := os.Stat(dep.BrokerKeypairStaged().Dir()); statErr == nil {
		t.Error("the rejected staged directory was left behind")
	}
}

func TestVerifyServerKeypairRejectsForeignCA(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	other := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()

	otherAuth, err := loadCertAuthority(other)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := otherAuth.IssueServerCertificate(other.CertificateSANs)
	if err != nil {
		t.Fatal(err)
	}
	kp := dep.BrokerKeypairStaged()
	if err := mkdirAll(kp.Dir()); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(kp.Cert(), certPEM, layout.PublicFileMode); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(kp.Key(), keyPEM, layout.SecretFileMode); err != nil {
		t.Fatal(err)
	}

	if err := verifyServerKeypair(kp, dep.TrustCA()); !errors.Is(err, ErrKeypairInvalid) {
		t.Fatalf("err = %v, want ErrKeypairInvalid", err)
	}
}

// --- helpers ----------------------------------------------------------------

// corruptKeypair replaces cert and key with unrelated, internally-inconsistent
// bytes — enough to fail verifyServerKeypair, but still present as files.
func corruptKeypair(t *testing.T, kp layout.Keypair) {
	t.Helper()
	if err := os.WriteFile(kp.Cert(), []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kp.Key(), []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// security status must detect a certificate/key mismatch, reading
// server-key.pem only to compare it — never printing it, never repairing it.
func TestStatusReportsKeypairMismatchWithoutRepairing(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()
	before := readKeypair(t, dep.BrokerKeypair())

	// Swap only the key for an unrelated one, leaving the certificate as-is
	// — a mismatch, not a wholesale corruption.
	other := openDomain(t, DefaultPolicy())
	overwrite(t, dep.BrokerKeypair().Key(), other.Paths().Deployment().BrokerKeypair().Key())

	report, err := Diagnose(dom.Paths().Root())
	if err != nil {
		t.Fatalf("Diagnose: %v", err)
	}
	if !report.KeypairMismatch {
		t.Fatal("Diagnose did not report the certificate/key mismatch")
	}

	after := readKeypair(t, dep.BrokerKeypair())
	if !bytes.Equal(after.cert, before.cert) {
		t.Error("Diagnose modified the certificate")
	}
	// The key was intentionally changed by the test setup above; Diagnose
	// itself must not have changed it further.
	stillOthers := readKeypair(t, other.Paths().Deployment().BrokerKeypair())
	if !bytes.Equal(after.key, stillOthers.key) {
		t.Error("Diagnose modified the key it was only supposed to compare")
	}
}

// --- Ordering: destruction is deferred past every failure point before ------
// --- the replacement is verified ---------------------------------------

// corruptBothCandidates puts the domain in the one state where repair mode's
// deferred-destruction path is reachable at all: both keypair/ and
// keypair.previous/ present and invalid.
func corruptBothCandidates(t *testing.T, dep layout.Deployment) {
	t.Helper()
	corruptKeypair(t, dep.BrokerKeypair())
	if err := mkdirAll(dep.BrokerKeypairPrevious().Dir()); err != nil {
		t.Fatal(err)
	}
	corruptKeypair(t, dep.BrokerKeypairPrevious())
}

// A failure inside verifyServerKeypair itself — the newly staged pair is
// rejected — must leave both pre-existing, unverifiable directories exactly
// as they were. Repair mode is only ever allowed to discard them once a
// replacement has already passed this exact check.
func TestSwapKeypairFailingVerificationLeavesExistingMaterialUntouched(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()
	corruptBothCandidates(t, dep)

	beforeLive := mustRead(t, dep.BrokerKeypair().Cert())
	beforeLiveKey := mustRead(t, dep.BrokerKeypair().Key())
	beforePrev := mustRead(t, dep.BrokerKeypairPrevious().Cert())
	beforePrevKey := mustRead(t, dep.BrokerKeypairPrevious().Key())

	// A certificate that will fail verifyServerKeypair — swapKeypair must
	// discover this only after staging, which is exactly where the ordering
	// under test matters.
	err := swapKeypair(dep, []byte("not a certificate"), []byte("not a key"))
	if !errors.Is(err, ErrKeypairInvalid) {
		t.Fatalf("err = %v, want ErrKeypairInvalid", err)
	}

	if _, statErr := os.Stat(dep.BrokerKeypair().Dir()); statErr != nil {
		t.Fatal("keypair/ was removed despite the replacement never passing verification")
	}
	if _, statErr := os.Stat(dep.BrokerKeypairPrevious().Dir()); statErr != nil {
		t.Fatal("keypair.previous/ was removed despite the replacement never passing verification")
	}
	if !bytes.Equal(mustRead(t, dep.BrokerKeypair().Cert()), beforeLive) ||
		!bytes.Equal(mustRead(t, dep.BrokerKeypair().Key()), beforeLiveKey) {
		t.Error("keypair/ content changed even though it was never validly replaced")
	}
	if !bytes.Equal(mustRead(t, dep.BrokerKeypairPrevious().Cert()), beforePrev) ||
		!bytes.Equal(mustRead(t, dep.BrokerKeypairPrevious().Key()), beforePrevKey) {
		t.Error("keypair.previous/ content changed even though nothing verified replaced it")
	}
	if _, statErr := os.Stat(dep.BrokerKeypairStaged().Dir()); statErr == nil {
		t.Error("the rejected staged/ directory was left behind")
	}
}

// A failure while staging the replacement — before verification is even
// attempted — must leave both pre-existing, unverifiable directories exactly
// as they were. This is an earlier failure point than rejection by
// verifyServerKeypair, and the ordering guarantee must hold there too.
func TestSwapKeypairFailingDuringStageLeavesExistingMaterialUntouched(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	dep := dom.Paths().Deployment()
	corruptBothCandidates(t, dep)

	beforeLive := mustRead(t, dep.BrokerKeypair().Cert())
	beforePrev := mustRead(t, dep.BrokerKeypairPrevious().Cert())

	// Make the broker directory read-only so mkdirAll(staged.Dir()) fails
	// after recoverKeypair's deferred no-op but before anything is written —
	// the earliest failure point swapKeypair has after deciding not to
	// destroy anything yet.
	if err := os.Chmod(dep.BrokerDir(), 0o500); err != nil {
		t.Skipf("cannot restrict permissions on this platform: %v", err)
	}
	defer os.Chmod(dep.BrokerDir(), 0o700)

	// A well-formed certificate to attempt writing — generated from the
	// same domain's own CA, since only the pre-existing keypair/ and
	// keypair.previous/ directories are corrupted, not the authority.
	auth, err := loadCertAuthority(dom)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := auth.IssueServerCertificate(dom.CertificateSANs)
	if err != nil {
		t.Fatal(err)
	}

	err = swapKeypair(dep, certPEM, keyPEM)
	if err == nil {
		t.Fatal("swapKeypair succeeded despite an unwritable broker directory")
	}

	if err := os.Chmod(dep.BrokerDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(dep.BrokerKeypair().Dir()); statErr != nil {
		t.Fatal("keypair/ was removed by a call that never reached a verified replacement")
	}
	if _, statErr := os.Stat(dep.BrokerKeypairPrevious().Dir()); statErr != nil {
		t.Fatal("keypair.previous/ was removed by a call that never reached a verified replacement")
	}
	if !bytes.Equal(mustRead(t, dep.BrokerKeypair().Cert()), beforeLive) {
		t.Error("keypair/ content changed despite the write failing before verification")
	}
	if !bytes.Equal(mustRead(t, dep.BrokerKeypairPrevious().Cert()), beforePrev) {
		t.Error("keypair.previous/ content changed despite the write failing before verification")
	}
}
