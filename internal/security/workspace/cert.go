package workspace

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/qunerve/qunerve/internal/security/layout"
)

// ReissueCertificate replaces the broker's server certificate and key.
//
// It reads only the broker CA — the account signer, the peering CA, the
// badge-signing key, and authority/operator.seed are all untouched, because
// none of them has anything to do with what this command replaces.
//
// The blast radius is exactly broker/keypair/: the CA is not rotated, no
// badge is invalidated, and the bootstrap credential needs no
// reconfiguration.
//
// It is also the one command able to repair a broker keypair that recovery
// alone cannot: if neither keypair/ nor keypair.previous/ verifies, every
// other writing command refuses and points here, and this one succeeds
// anyway — the certificate it is about to generate is independently verified
// before it is ever promoted, so an existing state with nothing trustworthy
// left in it does not need to block a fresh one.
func ReissueCertificate(dom *Domain) error {
	auth, err := loadCertAuthority(dom)
	if err != nil {
		return err
	}
	certPEM, keyPEM, err := auth.IssueServerCertificate(dom.CertificateSANs)
	if err != nil {
		return err
	}
	return swapKeypair(dom.paths.Deployment(), certPEM, keyPEM)
}

// ErrKeypairInvalid reports that a keypair directory does not hold a
// certificate and key that match each other, chain to this domain's trusted
// CA, fall within their validity window, and carry exactly serverAuth.
var ErrKeypairInvalid = errors.New("broker keypair is not valid")

// verifyServerKeypair runs the full production check on one keypair
// directory: the certificate and key correspond, the certificate chains to
// trustCAPath, the current time falls within its validity window, and its
// extended key usage is exactly serverAuth — no clientAuth, and nothing this
// package does not recognize.
//
// This is the check that must pass before a newly staged pair is promoted,
// and before a leftover keypair.previous/ is either restored or discarded, so
// it lives here rather than inline in each caller.
func verifyServerKeypair(kp layout.Keypair, trustCAPath string) error {
	certPEM, err := os.ReadFile(kp.Cert())
	if err != nil {
		return fmt.Errorf("%w: read %s: %v", ErrKeypairInvalid, kp.Cert(), err)
	}
	keyPEM, err := os.ReadFile(kp.Key())
	if err != nil {
		return fmt.Errorf("%w: read %s: %v", ErrKeypairInvalid, kp.Key(), err)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return fmt.Errorf("%w: certificate and key do not form a matching pair: %v", ErrKeypairInvalid, err)
	}

	block, _ := pem.Decode(certPEM)
	if block == nil {
		return fmt.Errorf("%w: certificate is not valid PEM", ErrKeypairInvalid)
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrKeypairInvalid, err)
	}

	anchorPEM, err := os.ReadFile(trustCAPath)
	if err != nil {
		return fmt.Errorf("%w: read trust anchor %s: %v", ErrKeypairInvalid, trustCAPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(anchorPEM) {
		return fmt.Errorf("%w: cannot parse trust anchor %s", ErrKeypairInvalid, trustCAPath)
	}
	// KeyUsages here is deliberately ExtKeyUsageAny: Verify's own usage
	// argument is containment ("has at least this one"), which is the wrong
	// question for a role check. The exact-set requirement below is what
	// actually enforces serverAuth-only, and it must run regardless of what
	// Verify would have accepted.
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       pool,
		CurrentTime: time.Now(),
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("%w: does not chain to the trusted CA, or is outside its validity window: %v", ErrKeypairInvalid, err)
	}
	if len(leaf.UnknownExtKeyUsage) != 0 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		return fmt.Errorf("%w: must carry exactly serverAuth, found %v (+%d unrecognized)",
			ErrKeypairInvalid, leaf.ExtKeyUsage, len(leaf.UnknownExtKeyUsage))
	}
	return nil
}

// swapKeypair performs a four-step directory swap:
//
//  1. write the new pair into keypair.staged/, fsync it, and verify it;
//  2. rename keypair/ -> keypair.previous/;
//  3. rename keypair.staged/ -> keypair/;
//  4. remove keypair.previous/.
//
// Each rename is atomic and a certificate and key are only ever written into
// the same directory together, so no interruption can produce a directory
// holding a certificate and key that disagree — the state between steps 2
// and 3, where keypair/ is briefly absent, is the only one recoverKeypair
// needs to handle.
func swapKeypair(dep layout.Deployment, certPEM, keyPEM []byte) error {
	staged := dep.BrokerKeypairStaged()
	live := dep.BrokerKeypair()
	previous := dep.BrokerKeypairPrevious()

	// A leftover staged/previous directory from an earlier interrupted
	// reissue must not be mistaken for space to write into now. This call is
	// in repair mode, but repair mode is careful about ordering: it restores
	// a verified previous/ over an invalid live/ (safe — that only replaces
	// bad material with material already proven good), and it clears a
	// stale staged/ left by an unrelated earlier run (safe — that garbage
	// has nothing to do with the pair we are about to write). What it will
	// not yet do is discard live/ and previous/ when neither verifies —
	// that decision is deliberately deferred past this call, to after our
	// own replacement has been staged, fsynced, and verified below. A
	// failure at any point before then must leave whatever existed here
	// exactly as it was found, not destroyed in exchange for nothing.
	if err := recoverKeypair(dep, true); err != nil {
		return err
	}

	if err := os.RemoveAll(staged.Dir()); err != nil {
		return fmt.Errorf("clear %s: %w", staged.Dir(), err)
	}
	if err := mkdirAll(staged.Dir()); err != nil {
		return err
	}
	if err := writeFile(staged.Cert(), certPEM, layout.PublicFileMode); err != nil {
		return err
	}
	if err := writeFile(staged.Key(), keyPEM, layout.SecretFileMode); err != nil {
		return err
	}
	if err := syncDir(staged.Dir()); err != nil {
		return err
	}

	// Never promote a pair that has not itself been verified. This is
	// defense against a bug in issuance, not an expected failure — but a
	// mismatched or wrongly scoped certificate must never become live merely
	// because it was the one just generated. A rejected pair is discarded
	// immediately rather than left for the next command's recovery pass to
	// find: there is nothing to preserve in a pair that never passed.
	if err := verifyServerKeypair(staged, dep.TrustCA()); err != nil {
		os.RemoveAll(staged.Dir())
		return fmt.Errorf("newly issued certificate failed verification before promotion: %w", err)
	}

	// Only now — with a verified, fsynced replacement sitting in staged/ —
	// is it safe to discard an unverifiable previous/ that recoverKeypair
	// deliberately left in place above. This is the one point in the whole
	// function where existing material that failed verification is actually
	// destroyed, and it happens after, never before, the replacement exists.
	// In every other path through this function previous/ is already gone
	// by this point (consumed by a restore, or removed as stale), so this is
	// a no-op there.
	if exists, err := dirExists(previous.Dir()); err != nil {
		return err
	} else if exists {
		if err := os.RemoveAll(previous.Dir()); err != nil {
			return fmt.Errorf("clear unrepairable %s: %w", previous.Dir(), err)
		}
		if err := syncDir(dep.BrokerDir()); err != nil {
			return err
		}
	}

	if err := renameIfExists(live.Dir(), previous.Dir()); err != nil {
		return err
	}
	if err := syncDir(dep.BrokerDir()); err != nil {
		return err
	}

	if err := os.Rename(staged.Dir(), live.Dir()); err != nil {
		return fmt.Errorf("rename %s to %s: %w", staged.Dir(), live.Dir(), err)
	}
	if err := syncDir(dep.BrokerDir()); err != nil {
		return err
	}

	if err := os.RemoveAll(previous.Dir()); err != nil {
		return fmt.Errorf("remove %s: %w", previous.Dir(), err)
	}
	return syncDir(dep.BrokerDir())
}

// renameIfExists renames src to dst if src exists, and reports any Stat
// failure other than "does not exist" rather than silently treating it the
// same as absence.
func renameIfExists(src, dst string) error {
	info, err := os.Stat(src)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("inspect %s: %w", src, err)
	case !info.IsDir():
		return fmt.Errorf("%s exists but is not a directory", src)
	}
	if err := os.Rename(src, dst); err != nil {
		return fmt.Errorf("rename %s to %s: %w", src, dst, err)
	}
	return nil
}

// recoverKeypair restores or clears whatever a previous, interrupted swap
// left behind.
//
// Restoring a *verified* previous/ over an invalid live/ happens unconditionally
// whenever previous/ actually holds a working pair: that is strictly using
// known-good material to replace known-bad material, and needs no special
// license regardless of caller. The one action that does need license is
// discarding state when neither live/ nor previous/ verifies — there is
// nothing known-good left to fall back on, so recovery is destructive rather
// than restorative. repair gates exactly that branch.
//
// With repair false — the conservative mode every writing command performs
// via OpenForWriting, including security badge new/reissue — an unrepairable
// state is left untouched and reported with an actionable error, because
// those commands have no independently-verified replacement of their own to
// fall back on.
//
// With repair true — used only inside swapKeypair, reached solely from
// security cert reissue — an unrepairable state is not cleared here at all.
// It is left exactly as found: swapKeypair stages, fsyncs, and verifies its
// own replacement first, and only after that succeeds does it discard what
// this function declined to touch. Clearing it here, before a verified
// replacement exists, would mean a failure while staging or verifying the
// new pair leaves nothing — destroyed for nothing gained. repair therefore
// only ever silences the actionable error below in favor of leaving the
// state alone for the caller to deal with once it has something better in
// hand.
func recoverKeypair(dep layout.Deployment, repair bool) error {
	live := dep.BrokerKeypair()
	previous := dep.BrokerKeypairPrevious()
	staged := dep.BrokerKeypairStaged()
	trustCA := dep.TrustCA()

	liveExists, err := dirExists(live.Dir())
	if err != nil {
		return err
	}
	prevExists, err := dirExists(previous.Dir())
	if err != nil {
		return err
	}

	switch {
	case prevExists && !liveExists:
		// The interruption between renaming live->previous and
		// staged->live. previous/ should hold the last intact pair — but
		// promoting it unverified here is exactly the class of bug this
		// whole check exists to close, so it is confirmed first.
		if err := verifyServerKeypair(previous, trustCA); err != nil {
			if !repair {
				return fmt.Errorf("cannot recover: keypair/ is missing and %s does not hold a valid pair either: %w\n\n"+
					"  this domain has no verified broker keypair and cannot be repaired automatically.\n"+
					"  inspect %s by hand — restore it from backup or replace it — then retry,\n"+
					"  or run `qunerve security cert reissue`, which can replace it outright.",
					previous.Dir(), err, previous.Dir())
			}
			// Repair mode: previous/ holds nothing worth keeping, but it is
			// not cleared here. swapKeypair discards it only after its own
			// replacement has been staged, fsynced, and verified — never
			// before, so a failure in between leaves this exactly as found.
			break
		}
		if err := os.Rename(previous.Dir(), live.Dir()); err != nil {
			return fmt.Errorf("recover interrupted certificate reissue: rename %s to %s: %w",
				previous.Dir(), live.Dir(), err)
		}
		if err := syncDir(dep.BrokerDir()); err != nil {
			return err
		}

	case prevExists && liveExists:
		if err := verifyServerKeypair(live, trustCA); err != nil {
			// live is broken. A previous/ that itself verifies is real
			// recovery material, and restoring it discards nothing that was
			// not already unusable — so this happens regardless of repair.
			if prevErr := verifyServerKeypair(previous, trustCA); prevErr == nil {
				if err := os.RemoveAll(live.Dir()); err != nil {
					return fmt.Errorf("remove invalid %s: %w", live.Dir(), err)
				}
				if err := os.Rename(previous.Dir(), live.Dir()); err != nil {
					return fmt.Errorf("restore %s to %s: %w", previous.Dir(), live.Dir(), err)
				}
				return syncDir(dep.BrokerDir())
			}
			// Neither candidate verifies.
			if !repair {
				return fmt.Errorf("%w\n\n"+
					"  %s was preserved rather than removed, since recovery could not confirm that\n"+
					"  either it or keypair/ is valid. Run `qunerve security cert reissue`, which\n"+
					"  verifies its own replacement independently and does not depend on either\n"+
					"  directory being trustworthy.",
					err, previous.Dir())
			}
			// Repair mode: nothing here is known-good, but neither directory
			// is cleared here. swapKeypair discards them only once its own
			// replacement has been staged, fsynced, and verified — never
			// before, so a failure in between leaves this exactly as found.
			break
		}
		// live is valid: the swap most likely completed and only the final
		// cleanup step did not run. previous/ is stale.
		if err := os.RemoveAll(previous.Dir()); err != nil {
			return fmt.Errorf("remove stale %s: %w", previous.Dir(), err)
		}
		if err := syncDir(dep.BrokerDir()); err != nil {
			return err
		}
	}

	// keypair.staged/ is never trusted or promoted after a crash — a
	// half-written pair could be sitting in it — so any leftover is
	// discarded outright, not inspected.
	stagedExists, err := dirExists(staged.Dir())
	if err != nil {
		return err
	}
	if stagedExists {
		if err := os.RemoveAll(staged.Dir()); err != nil {
			return fmt.Errorf("discard stale %s: %w", staged.Dir(), err)
		}
		return syncDir(dep.BrokerDir())
	}
	return nil
}

// dirExists reports whether dir exists and is a directory, treating any
// Stat error other than "does not exist" as a hard failure rather than
// silently folding it into "absent".
func dirExists(dir string) (bool, error) {
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("inspect %s: %w", dir, err)
	case !info.IsDir():
		return false, fmt.Errorf("%s exists but is not a directory", dir)
	}
	return true, nil
}
