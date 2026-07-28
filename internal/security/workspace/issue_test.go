package workspace

import (
	"crypto/ed25519"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/security/badge"
	"github.com/qunerve/qunerve/internal/security/layout"
)

func openDomain(t *testing.T, policy Policy) *Domain {
	t.Helper()
	root := createDomain(t, policy)
	dom, err := Open(root)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return dom
}

func TestIssueBadgesHappyPath(t *testing.T) {
	dom := openDomain(t, Policy{ClientAuthRequired: true, PeeringIdentities: true})

	issued, err := IssueBadges(dom, layout.KindSidecar, []string{"api", "worker"})
	if err != nil {
		t.Fatalf("IssueBadges: %v", err)
	}
	if len(issued) != 2 {
		t.Fatalf("issued = %v, want 2 names", issued)
	}

	for _, name := range issued {
		path, err := dom.Paths().Deployment().Badge(layout.KindSidecar, name)
		if err != nil {
			t.Fatal(err)
		}
		verifyRoundTrip(t, dom, path, layout.KindSidecar, name, true, true)
	}
}

func TestOperatorBadgeNeverCarriesPeeringIdentity(t *testing.T) {
	dom := openDomain(t, Policy{ClientAuthRequired: false, PeeringIdentities: true})
	issued, err := IssueBadges(dom, layout.KindOperator, []string{"local"})
	if err != nil {
		t.Fatalf("IssueBadges: %v", err)
	}
	path, _ := dom.Paths().Deployment().Badge(layout.KindOperator, issued[0])
	// hasPeering=false regardless of the domain's peering policy: only a
	// sidecar peers.
	verifyRoundTrip(t, dom, path, layout.KindOperator, "local", false, false)
}

// The key safeguard: a name later in the batch failing must not undo names
// that already succeeded, regardless of position.
func TestBatchIssuanceKeepsSuccessesAroundAFailure(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())

	// Pre-create "worker" so it collides mid-batch.
	if _, err := IssueBadges(dom, layout.KindSidecar, []string{"worker"}); err != nil {
		t.Fatalf("pre-create: %v", err)
	}

	issued, err := IssueBadges(dom, layout.KindSidecar, []string{"api", "worker", "queue"})
	if err == nil {
		t.Fatal("expected an error for the colliding name")
	}
	if !errors.Is(err, ErrBadgeExists) {
		t.Fatalf("err = %v, want ErrBadgeExists", err)
	}

	// Both "api" (before the failure) and "queue" (after it) must exist.
	for _, name := range []string{"api", "queue"} {
		path, perr := dom.Paths().Deployment().Badge(layout.KindSidecar, name)
		if perr != nil {
			t.Fatal(perr)
		}
		if _, statErr := os.Stat(path); statErr != nil {
			t.Errorf("%s was not created despite a later/earlier failure in the batch: %v", name, statErr)
		}
	}
	names := map[string]bool{}
	for _, n := range issued {
		names[n] = true
	}
	if !names["api"] || !names["queue"] || names["worker"] {
		t.Errorf("issued = %v, want api and queue but not worker", issued)
	}
}

func TestIssueBadgesRejectsExistingIdentity(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	if _, err := IssueBadges(dom, layout.KindSidecar, []string{"api"}); err != nil {
		t.Fatal(err)
	}
	_, err := IssueBadges(dom, layout.KindSidecar, []string{"api"})
	if !errors.Is(err, ErrBadgeExists) {
		t.Fatalf("err = %v, want ErrBadgeExists", err)
	}
}

// Reissuing a nonexistent badge is refused, and names the fix — it is not a
// second way to create one.
func TestReissueRequiresAnExistingBadge(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	err := ReissueBadge(dom, layout.KindSidecar, "ghost")
	if !errors.Is(err, ErrBadgeNotFound) {
		t.Fatalf("err = %v, want ErrBadgeNotFound", err)
	}
}

func TestReissueReplacesOnlyTheOneBadge(t *testing.T) {
	dom := openDomain(t, Policy{ClientAuthRequired: true, PeeringIdentities: true})
	if _, err := IssueBadges(dom, layout.KindSidecar, []string{"api", "worker"}); err != nil {
		t.Fatal(err)
	}
	dep := dom.Paths().Deployment()
	apiPath, _ := dep.Badge(layout.KindSidecar, "api")
	workerPath, _ := dep.Badge(layout.KindSidecar, "worker")

	before, err := os.ReadFile(apiPath)
	if err != nil {
		t.Fatal(err)
	}
	workerBefore, err := os.ReadFile(workerPath)
	if err != nil {
		t.Fatal(err)
	}

	if err := ReissueBadge(dom, layout.KindSidecar, "api"); err != nil {
		t.Fatalf("ReissueBadge: %v", err)
	}

	after, err := os.ReadFile(apiPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(before) == string(after) {
		t.Error("reissue did not change the badge content")
	}
	workerAfter, err := os.ReadFile(workerPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(workerBefore) != string(workerAfter) {
		t.Error("reissuing one badge modified another")
	}

	// The credential inside is genuinely different — this is a fresh
	// identity, not the same one re-signed.
	verifyRoundTrip(t, dom, apiPath, layout.KindSidecar, "api", true, true)
}

// Reissue is not revocation: the previous credential must still authenticate
// after a new one has been minted for the same name. This test asserts it at
// the JWT level, since the old badge file is gone by design — reissue is not
// asked to keep a copy of what it replaced, only to not invalidate it
// server-side, which a fresh NATS user (rather than a renewed one) satisfies.
func TestReissueIsNotRevocation(t *testing.T) {
	dom := openDomain(t, DefaultPolicy())
	if _, err := IssueBadges(dom, layout.KindSidecar, []string{"api"}); err != nil {
		t.Fatal(err)
	}
	path, _ := dom.Paths().Deployment().Badge(layout.KindSidecar, "api")
	oldData, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	oldBadge := verifyRoundTrip(t, dom, path, layout.KindSidecar, "api", false, true)
	oldCreds := oldBadge.Credentials()

	if err := ReissueBadge(dom, layout.KindSidecar, "api"); err != nil {
		t.Fatal(err)
	}
	newBadge := verifyRoundTrip(t, dom, path, layout.KindSidecar, "api", false, true)
	if string(oldCreds) == string(newBadge.Credentials()) {
		t.Fatal("reissue produced the same credential instead of a fresh one")
	}
	// The old badge bytes still parse and verify against this domain's
	// verifier — nothing server-side was told to reject them, which is what
	// "reissue is not revocation" means operationally.
	oldTok, err := badge.Parse(oldData)
	if err != nil {
		t.Fatalf("old badge no longer parses: %v", err)
	}
	if _, err := oldTok.Verify(mustVerifier(t, dom), time.Now()); err != nil {
		t.Fatalf("old badge no longer verifies after reissue: %v", err)
	}
}

// The safeguard by name: issuing or reissuing a badge must not require
// authority/operator.seed. Proven by making it unreadable and confirming the
// operation still succeeds — inspection alone cannot rule out a future
// regression the way this can.
func TestIssuanceNeverOpensOperatorSeed(t *testing.T) {
	dom := openDomain(t, Policy{ClientAuthRequired: true, PeeringIdentities: true})
	seedPath := dom.Paths().Authority().OperatorSeed()
	if err := os.Chmod(seedPath, 0o000); err != nil {
		t.Skipf("cannot restrict permissions on this platform: %v", err)
	}
	defer os.Chmod(seedPath, 0o600)

	if _, err := IssueBadges(dom, layout.KindSidecar, []string{"api"}); err != nil {
		t.Fatalf("IssueBadges failed with operator.seed unreadable: %v", err)
	}
	if err := ReissueBadge(dom, layout.KindSidecar, "api"); err != nil {
		t.Fatalf("ReissueBadge failed with operator.seed unreadable: %v", err)
	}
}

// verifyRoundTrip parses and verifies the badge at path, asserting its kind
// and name, and optionally that it carries the client/peering material a
// policy would call for.
func verifyRoundTrip(t *testing.T, dom *Domain, path string, kind layout.Kind, name string, wantClient, wantPeering bool) *badge.Badge {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	tok, err := badge.Parse(data)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	b, err := tok.Verify(mustVerifier(t, dom), time.Now())
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if b.Kind() != kind || b.Name() != name {
		t.Fatalf("got %s/%s, want %s/%s", b.Kind(), b.Name(), kind, name)
	}
	if b.HasClientCertificate() != wantClient {
		t.Errorf("HasClientCertificate() = %t, want %t", b.HasClientCertificate(), wantClient)
	}
	if b.HasPeeringIdentity() != wantPeering {
		t.Errorf("HasPeeringIdentity() = %t, want %t", b.HasPeeringIdentity(), wantPeering)
	}
	return b
}

func mustVerifier(t *testing.T, dom *Domain) ed25519.PublicKey {
	t.Helper()
	pub, err := readVerifier(dom.Paths().Deployment())
	if err != nil {
		t.Fatalf("readVerifier: %v", err)
	}
	return pub
}
