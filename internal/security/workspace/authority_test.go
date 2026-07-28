package workspace

import (
	"errors"
	"os"
	"testing"
)

// A correctly signed artifact built from swapped-in authority material would
// still verify — the signature only proves internal consistency, never that
// the key came from this domain. These tests confirm loadIssuingAuthority and
// loadCertAuthority catch the substitution before anything is issued, rather
// than trusting whatever parses.

func TestLoadIssuingAuthorityRejectsSwappedAccountSeed(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	other := openDomain(t, DefaultPolicy())

	overwrite(t, other.Paths().Authority().AccountSeed(), dom.Paths().Authority().AccountSeed())

	_, err := loadIssuingAuthority(other)
	if !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("err = %v, want ErrAuthorityMismatch", err)
	}
}

func TestLoadIssuingAuthorityRejectsSwappedBrokerCA(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	other := openDomain(t, DefaultPolicy())

	// Swap in another domain's complete, internally-consistent CA — a
	// matching cert/key pair on its own, just not this domain's.
	overwrite(t, other.Paths().Authority().CACert(), dom.Paths().Authority().CACert())
	overwrite(t, other.Paths().Authority().CAKey(), dom.Paths().Authority().CAKey())

	_, err := loadIssuingAuthority(other)
	if !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("err = %v, want ErrAuthorityMismatch", err)
	}
	if _, err := loadCertAuthority(other); !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("loadCertAuthority err = %v, want ErrAuthorityMismatch", err)
	}
}

func TestLoadIssuingAuthorityRejectsSwappedPeeringCA(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	other := openDomain(t, DefaultPolicy())

	overwrite(t, other.Paths().Authority().PeeringCACert(), dom.Paths().Authority().PeeringCACert())
	overwrite(t, other.Paths().Authority().PeeringCAKey(), dom.Paths().Authority().PeeringCAKey())

	if _, err := loadIssuingAuthority(other); !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("err = %v, want ErrAuthorityMismatch", err)
	}
}

// A CA certificate whose key does not correspond to it at all — not even
// another domain's CA, just a mismatched pair — must be caught by the
// keypair check inside loadCA itself, independent of the trust-anchor
// comparison.
func TestLoadIssuingAuthorityRejectsMismatchedCAKeypair(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	other := openDomain(t, DefaultPolicy())

	// The certificate stays dom's own; only the key is replaced with
	// another domain's, so the CA cert no longer matches its own key file.
	overwrite(t, dom.Paths().Authority().CAKey(), other.Paths().Authority().CAKey())

	_, err := loadIssuingAuthority(dom)
	if !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("err = %v, want ErrAuthorityMismatch", err)
	}
}

func TestLoadIssuingAuthorityRejectsSwappedBadgeSigningKey(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	other := openDomain(t, DefaultPolicy())

	overwrite(t, other.Paths().Authority().BadgeSigningKey(), dom.Paths().Authority().BadgeSigningKey())

	_, err := loadIssuingAuthority(other)
	if !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("err = %v, want ErrAuthorityMismatch", err)
	}
}

// The verifier is published in two places — authority/badge-signing.pub and
// deployment/trust/badge-signing.pub — and both are checked, not just one.
func TestLoadIssuingAuthorityRejectsMismatchedPublishedVerifier(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	other := openDomain(t, DefaultPolicy())

	// Leave authority/badge-signing.pub alone (so it still matches the key)
	// but corrupt the copy under deployment/trust/ — a divergence between
	// the two published copies rather than a swap of the key itself.
	overwrite(t, dom.Paths().Deployment().TrustBadgeSigningPub(), other.Paths().Deployment().TrustBadgeSigningPub())

	_, err := loadIssuingAuthority(dom)
	if !errors.Is(err, ErrAuthorityMismatch) {
		t.Fatalf("err = %v, want ErrAuthorityMismatch", err)
	}
}

// A clean, untampered domain must still load and issue normally — these
// checks reject a mismatch, not every load.
func TestLoadIssuingAuthoritySucceedsOnAnUntamperedDomain(t *testing.T) {
	dom := openDomain(t, Policy{ClientAuthRequired: true, PeeringIdentities: true})
	if _, err := loadIssuingAuthority(dom); err != nil {
		t.Fatalf("loadIssuingAuthority on a clean domain: %v", err)
	}
	if _, err := loadCertAuthority(dom); err != nil {
		t.Fatalf("loadCertAuthority on a clean domain: %v", err)
	}
}

// overwrite copies src's bytes onto dst, preserving dst's own permissions.
func overwrite(t *testing.T, dst, src string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("stat %s: %v", dst, err)
	}
	if err := os.WriteFile(dst, data, info.Mode()); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
}
