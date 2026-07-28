package project

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/security/layout"
	"github.com/qunerve/qunerve/internal/security/workspace"
)

// --- Badge declaration and identity cross-checks ---------------------------

func TestCrossCheck1NodeIDMustMatchFilename(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	overwriteFile(t, filepath.Join(f.dir, "sidecars", "api.yaml"),
		"node:\n  id: worker\n  ipc_socket_path: .qunerve/run/api.sock\n")

	_, err := Load(f.dir, SidecarScope("api"), time.Now())
	if err == nil {
		t.Fatal("node.id disagreeing with the filename was accepted")
	}
	if !strings.Contains(err.Error(), "does not match the filename") {
		t.Errorf("error does not explain the mismatch: %v", err)
	}
}

func TestLoadSidecarConfigReadsDeclaration(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	cfg, err := LoadSidecarConfig(f.dir, "api")
	if err != nil {
		t.Fatalf("LoadSidecarConfig: %v", err)
	}
	if cfg.Node.ID != "api" {
		t.Errorf("Node.ID = %q, want api", cfg.Node.ID)
	}
}

func TestLoadSidecarConfigRejectsNameMismatch(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	overwriteFile(t, filepath.Join(f.dir, "sidecars", "api.yaml"),
		"node:\n  id: worker\n  ipc_socket_path: .qunerve/run/api.sock\n")

	if _, err := LoadSidecarConfig(f.dir, "api"); err == nil {
		t.Fatal("node.id disagreeing with the filename was accepted")
	}
}

func TestCrossCheck2MissingBadgeNamesTheFix(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeSidecar(t, f.dir, "worker")

	_, err := Load(f.dir, SidecarScope("worker"), time.Now())
	if !errors.Is(err, ErrBadgeMissing) {
		t.Fatalf("err = %v, want ErrBadgeMissing", err)
	}
	if !strings.Contains(err.Error(), "qunerve security badge new sidecar worker") {
		t.Errorf("error does not name the exact fix: %v", err)
	}
}

// Check 4: the signed name must match. This is what makes a renamed file
// useless — filenames alone would let api.badge be copied to worker.badge,
// handing worker another identity.
func TestCrossCheck4RenamedBadgeIsRejected(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeSidecar(t, f.dir, "worker")

	apiBadge := filepath.Join(f.depRoot(), "badges", "sidecar", "api.badge")
	workerBadge := filepath.Join(f.depRoot(), "badges", "sidecar", "worker.badge")
	if err := os.Rename(apiBadge, workerBadge); err != nil {
		t.Fatal(err)
	}

	_, err := Load(f.dir, SidecarScope("worker"), time.Now())
	if err == nil {
		t.Fatal("a badge renamed to another sidecar's name verified successfully")
	}
}

func TestCrossCheck3WrongKindIsRejected(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())

	// An operator badge presented where a sidecar badge is expected.
	dep := layout.NewDeployment(f.depRoot())
	operatorBadge, err := dep.Badge(layout.KindOperator, "local")
	if err != nil {
		t.Fatal(err)
	}
	sidecarPath, err := dep.Badge(layout.KindSidecar, "impostor")
	if err != nil {
		t.Fatal(err)
	}
	data := mustReadFile(t, operatorBadge)
	if err := os.WriteFile(sidecarPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	writeSidecar(t, f.dir, "impostor")

	_, err = Load(f.dir, SidecarScope("impostor"), time.Now())
	if err == nil {
		t.Fatal("an operator badge filed as a sidecar badge was accepted")
	}
}

// Check 5: exact identity-set match against the policy snapshot. A badge
// carrying a certificate the policy did not call for is as wrong as one
// missing a certificate it did — both mean the badge came from elsewhere.
func TestCrossCheck5IdentitySetMustMatchPolicySnapshotExactly(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy()) // client_auth_required: false

	// The badge was legitimately issued without a client certificate. Now
	// claim, consistently in both deployment.yaml and broker-security.yaml,
	// that the policy requires one — both files are unsigned, so this is
	// exactly the after-the-fact tampering check 5 exists to catch. Editing
	// both keeps the broker-posture cross-check (which runs earlier, over
	// exactly these two files) satisfied, so this test isolates check 5
	// rather than tripping that one instead.
	for _, path := range []string{
		filepath.Join(f.depRoot(), "deployment.yaml"),
		filepath.Join(f.depRoot(), "broker", "broker-security.yaml"),
	} {
		data := string(mustReadFile(t, path))
		edited := strings.Replace(data, "client_auth_required: false", "client_auth_required: true", 1)
		if edited == data {
			t.Fatalf("test setup: policy line not found in %s", path)
		}
		overwriteFile(t, path, edited)
	}
	// The bootstrap-keypair-presence check also compares against
	// client_auth_required, so it must be satisfied too — with a
	// placeholder, since only its existence is checked at this step, not
	// its validity — or it would trip before check 5 does.
	if err := os.MkdirAll(filepath.Join(f.depRoot(), "bootstrap", "keypair"), 0o700); err != nil {
		t.Fatal(err)
	}

	_, err := Load(f.dir, SidecarScope("api"), time.Now())
	if !errors.Is(err, ErrIdentitySetMismatch) {
		t.Fatalf("err = %v, want ErrIdentitySetMismatch", err)
	}
}

// An operator badge never carries a peering identity, regardless of the
// domain's peering policy — only a sidecar peers.
func TestOperatorBadgeNeverExpectedToCarryPeeringIdentity(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy()) // peering_identities: true
	r, err := Load(f.dir, OperatorScope("local"), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if r.OperatorBadge.HasPeeringIdentity() {
		t.Fatal("an operator badge unexpectedly carries a peering identity")
	}
}

// --- Embedded certificate checks, reached through the full loader ----------

func TestEmbeddedCertificateFromForeignCAIsRejected(t *testing.T) {
	f := newProjectFixture(t, workspace.Policy{ClientAuthRequired: true, PeeringIdentities: true})
	other := newProjectFixture(t, workspace.Policy{ClientAuthRequired: true, PeeringIdentities: true})

	// A badge's embedded certificate can't be tampered with directly without
	// breaking the badge's own signature, so instead corrupt the trust
	// anchor it is checked against. The peering CA is swapped rather than
	// the broker CA specifically so this test isolates the embedded-
	// certificate check in resolveBadge from the broker certificate check
	// that already runs as a common step for every scope — if the broker CA
	// were the one swapped, Load would fail there first, for an unrelated
	// reason, before ever reaching the check this test means to exercise.
	overwriteFile(t, filepath.Join(f.depRoot(), "trust", "peering-ca.pem"),
		string(mustReadFile(t, filepath.Join(other.depRoot(), "trust", "peering-ca.pem"))))

	_, err := Load(f.dir, SidecarScope("api"), time.Now())
	if err == nil {
		t.Fatal("an embedded peering certificate verified against the wrong CA")
	}
}

// --- unused badges are reported, never treated as an error -----------------

func TestUndeclaredBadgeIsUnusedNotAnError(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	if _, err := workspace.IssueBadges(mustOpen(t, f.domain), layout.KindSidecar, []string{"orphan"}); err != nil {
		t.Fatal(err)
	}

	r, err := Load(f.dir, StatusScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	found := false
	for _, s := range r.Status.UnusedSidecarBadges {
		if s.Name == "orphan" {
			found = true
			if s.Problem != "" {
				t.Errorf("orphan badge Problem = %q, want empty for a validly issued, merely unused badge", s.Problem)
			}
		}
	}
	if !found {
		t.Errorf("UnusedSidecarBadges = %+v, want to include %q", r.Status.UnusedSidecarBadges, "orphan")
	}

	// And it must never be deleted by a mere Load.
	path, err := layout.NewDeployment(f.depRoot()).Badge(layout.KindSidecar, "orphan")
	if err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(path); statErr != nil {
		t.Error("Load deleted an unused badge")
	}
}

// An unused badge is still resolved, not merely listed, so status catches a
// badge that is expired, malformed, wrong-kind, or
// mismatched even though nothing currently declares it.
func TestUnusedBadgeStillResolvedAndFaultReported(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	if _, err := workspace.IssueBadges(mustOpen(t, f.domain), layout.KindSidecar, []string{"orphan"}); err != nil {
		t.Fatal(err)
	}
	// File api's already-issued badge under orphan's name too — the same
	// signed-name-vs-filename mismatch check 4 catches, but here on a badge
	// with no declaration at all.
	apiBadge := filepath.Join(f.depRoot(), "badges", "sidecar", "api.badge")
	orphanBadge := filepath.Join(f.depRoot(), "badges", "sidecar", "orphan.badge")
	overwriteFile(t, orphanBadge, string(mustReadFile(t, apiBadge)))

	r, err := Load(f.dir, StatusScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	found := false
	for _, s := range r.Status.UnusedSidecarBadges {
		if s.Name == "orphan" {
			found = true
			if s.Problem == "" {
				t.Error("a badge filed under a name it was never signed for was reported as unused but not as faulty")
			}
		}
	}
	if !found {
		t.Fatalf("UnusedSidecarBadges = %+v, want to include %q", r.Status.UnusedSidecarBadges, "orphan")
	}
}

func mustOpen(t *testing.T, domainRoot string) *workspace.Domain {
	t.Helper()
	dom, err := workspace.Open(domainRoot)
	if err != nil {
		t.Fatal(err)
	}
	return dom
}
