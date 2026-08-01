package embedded

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/auth/layout"
	"github.com/qunerve/qunerve/internal/auth/workspace"
	"github.com/qunerve/qunerve/internal/project"
)

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func mustLoadCertPool(t *testing.T, path string) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(mustReadFile(t, path)) {
		t.Fatalf("parse certificate %s", path)
	}
	return pool
}

// decodeTestVerifier reads a PKIX PEM Ed25519 public key — the same shape
// internal/auth/identity.DecodeVerifier reads, duplicated here rather
// than imported since this test has no other reason to touch that package.
func decodeTestVerifier(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("got %T, want ed25519.PublicKey", parsed)
	}
	return key, nil
}

// realBadgeFixture creates a real domain (through the production workspace
// package, exactly as `qunerve auth new` + `qunerve auth badge new` would) and
// issues one sidecar badge, returning the badge bytes and the trust
// material a mounted deployment/ tree's trust/ directory would supply.
func realBadgeFixture(t *testing.T, policy workspace.Policy, name string) ([]byte, TrustMaterial) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "example-security")
	if err := workspace.Create(workspace.CreateOptions{Name: "example-security", Root: root, Policy: policy}); err != nil {
		t.Fatalf("Create domain: %v", err)
	}
	dom, err := workspace.Open(root)
	if err != nil {
		t.Fatalf("Open domain: %v", err)
	}
	if _, err := workspace.IssueBadges(dom, layout.KindSidecar, []string{name}); err != nil {
		t.Fatalf("issue sidecar badge: %v", err)
	}

	dep := layout.NewBundle(filepath.Join(root, "bundle"))
	badgePath, err := dep.Badge(layout.KindSidecar, name)
	if err != nil {
		t.Fatal(err)
	}
	badgeBytes := mustReadFile(t, badgePath)

	verifierPEM := mustReadFile(t, dep.TrustBadgeSigningPub())
	verifier, err := decodeTestVerifier(verifierPEM)
	if err != nil {
		t.Fatal(err)
	}
	serverCA := mustLoadCertPool(t, dep.TrustCA())
	peeringCA := mustLoadCertPool(t, dep.TrustPeeringCA())

	return badgeBytes, TrustMaterial{BadgeVerifier: verifier, ServerCA: serverCA, PeeringCA: peeringCA}
}

func TestFromBadgeResolvesCredentialsAndClientCertificate(t *testing.T) {
	badgeBytes, trust := realBadgeFixture(t, workspace.Policy{ClientAuthRequired: true, PeeringIdentities: true}, "api")

	rc := &project.RuntimeConfig{}
	if err := FromBadge(badgeBytes, trust).resolve(rc, "api", "unused", time.Now()); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if rc.NodeID != "api" {
		t.Errorf("NodeID = %q, want api", rc.NodeID)
	}
	if len(rc.NATSCredentials) == 0 {
		t.Error("NATSCredentials is empty")
	}
	if rc.ServerCA == nil {
		t.Error("ServerCA is nil")
	}
	if rc.ClientCertificate == nil {
		t.Fatal("ClientCertificate is nil under client_auth_required: true")
	}
	if len(rc.ClientCertificate.Certificate) == 0 {
		t.Error("ClientCertificate carries no certificate bytes")
	}
}

func TestFromBadgeFailsAtConstructionOnAnExpiredBadge(t *testing.T) {
	badgeBytes, trust := realBadgeFixture(t, workspace.DefaultPolicy(), "api")

	rc := &project.RuntimeConfig{}
	farFuture := time.Now().Add(365 * 24 * time.Hour)
	err := FromBadge(badgeBytes, trust).resolve(rc, "api", "unused", farFuture)
	if err == nil {
		t.Fatal("an expired badge (90-day lifetime, evaluated a year out) was accepted")
	}
}

func TestFromBadgeRejectsAnOperatorBadge(t *testing.T) {
	root := filepath.Join(t.TempDir(), "example-security")
	if err := workspace.Create(workspace.CreateOptions{Name: "example-security", Root: root, Policy: workspace.DefaultPolicy()}); err != nil {
		t.Fatalf("Create domain: %v", err)
	}
	dom, err := workspace.Open(root)
	if err != nil {
		t.Fatalf("Open domain: %v", err)
	}
	if _, err := workspace.IssueBadges(dom, layout.KindOperator, []string{"local"}); err != nil {
		t.Fatalf("issue operator badge: %v", err)
	}
	dep := layout.NewBundle(filepath.Join(root, "bundle"))
	badgePath, err := dep.Badge(layout.KindOperator, "local")
	if err != nil {
		t.Fatal(err)
	}
	badgeBytes := mustReadFile(t, badgePath)
	verifierPEM := mustReadFile(t, dep.TrustBadgeSigningPub())
	verifier, err := decodeTestVerifier(verifierPEM)
	if err != nil {
		t.Fatal(err)
	}
	trust := TrustMaterial{
		BadgeVerifier: verifier,
		ServerCA:      mustLoadCertPool(t, dep.TrustCA()),
		PeeringCA:     mustLoadCertPool(t, dep.TrustPeeringCA()),
	}

	rc := &project.RuntimeConfig{}
	if err := FromBadge(badgeBytes, trust).resolve(rc, "local", "unused", time.Now()); err == nil {
		t.Fatal("an operator badge was accepted for a runtime connection")
	}
}

// The badge's signed name must match rc.NodeID — the identity this client
// is about to run as — not merely whatever name the fixture happened to
// issue it under.
func TestFromBadgeRejectsNodeIDMismatch(t *testing.T) {
	badgeBytes, trust := realBadgeFixture(t, workspace.DefaultPolicy(), "api")

	rc := &project.RuntimeConfig{}
	if err := FromBadge(badgeBytes, trust).resolve(rc, "worker", "unused", time.Now()); err == nil {
		t.Fatal("a badge signed for api was accepted for NodeID worker")
	}
}

// An omitted NodeID defaults to the badge's own verified name — the only
// name it could ever match — rather than the instance-derived default
// Insecure falls back to, which a badge could never satisfy.
func TestFromBadgeDefaultsNodeIDToBadgeName(t *testing.T) {
	badgeBytes, trust := realBadgeFixture(t, workspace.DefaultPolicy(), "api")

	rc := &project.RuntimeConfig{}
	if err := FromBadge(badgeBytes, trust).resolve(rc, "", "some-instance-id", time.Now()); err != nil {
		t.Fatalf("resolve with an unset NodeID: %v", err)
	}
	if rc.NodeID != "api" {
		t.Errorf("NodeID = %q, want the badge's own name %q", rc.NodeID, "api")
	}
}

// A present peering certificate must be validated even though embedded
// mode has no peering option of its own: the signature covers it but does
// not validate it, so a corrupted or foreign-CA peering identity inside an
// otherwise-valid badge must still be caught here.
func TestFromBadgeValidatesAPresentPeeringCertificate(t *testing.T) {
	badgeBytes, trust := realBadgeFixture(t, workspace.Policy{ClientAuthRequired: false, PeeringIdentities: true}, "api")

	// Swap the peering CA for an unrelated one: the badge's embedded
	// peering certificate — signed by the real peering CA — no longer
	// chains to what TrustMaterial anchors, even though everything else
	// about the badge (signature, name, kind) is untouched and valid.
	otherRoot := filepath.Join(t.TempDir(), "other-security")
	if err := workspace.Create(workspace.CreateOptions{Name: "other-security", Root: otherRoot, Policy: workspace.DefaultPolicy()}); err != nil {
		t.Fatalf("Create other domain: %v", err)
	}
	otherDep := layout.NewBundle(filepath.Join(otherRoot, "bundle"))
	trust.PeeringCA = mustLoadCertPool(t, otherDep.TrustPeeringCA())

	rc := &project.RuntimeConfig{}
	if err := FromBadge(badgeBytes, trust).resolve(rc, "api", "unused", time.Now()); err == nil {
		t.Fatal("a peering certificate that does not chain to the anchored peering CA was accepted")
	}
}

// A nil ServerCA must be rejected at construction rather than silently
// falling back to the system trust store when handed to TLS later.
func TestFromBadgeRejectsMissingServerCA(t *testing.T) {
	badgeBytes, trust := realBadgeFixture(t, workspace.DefaultPolicy(), "api")
	trust.ServerCA = nil

	rc := &project.RuntimeConfig{}
	err := FromBadge(badgeBytes, trust).resolve(rc, "api", "unused", time.Now())
	if err == nil {
		t.Fatal("a TrustMaterial with a nil ServerCA was accepted")
	}
	if !strings.Contains(err.Error(), "TrustMaterial is incomplete") {
		t.Errorf("error does not name the missing anchor: %v", err)
	}
}

// A nil PeeringCA must be rejected too, even for a badge that happens not
// to carry a peering certificate — TrustMaterial is meant to mirror a
// mounted deployment/ tree's trust/ directory in full, and an incomplete
// one is refused rather than accepted until it happens to matter.
func TestFromBadgeRejectsMissingPeeringCA(t *testing.T) {
	// client_auth_required: false and a badge whose peering certificate is
	// never actually resolved (no downstream cert-verification failure
	// possible) isolates the anchors check itself — PeeringIdentities is
	// still true so TrustMaterial is genuinely incomplete for this domain,
	// but nothing later in resolve would fail on its own if the anchors
	// check didn't run first.
	badgeBytes, trust := realBadgeFixture(t, workspace.Policy{ClientAuthRequired: false, PeeringIdentities: false}, "api")
	trust.PeeringCA = nil

	rc := &project.RuntimeConfig{}
	err := FromBadge(badgeBytes, trust).resolve(rc, "api", "unused", time.Now())
	if err == nil {
		t.Fatal("a TrustMaterial with a nil PeeringCA was accepted")
	}
	if !strings.Contains(err.Error(), "TrustMaterial is incomplete") {
		t.Errorf("error does not come from the anchors check (got a downstream failure instead?): %v", err)
	}
}

func TestOptionsSecurityUnsetFailsAtConstruction(t *testing.T) {
	// The zero SecuritySource's requiredScheme() defaults to "tls" (the
	// safer of the two), so this uses a tls:// URL — a nats:// URL would
	// also be refused, but for the scheme mismatch, masking whether the
	// unset-Security check itself ran.
	_, err := NewClient("tls://127.0.0.1:4222", Options{NodeID: "n1"})
	if err == nil {
		t.Fatal("NewClient succeeded with no Security source set")
	}
	if !strings.Contains(err.Error(), "Security is required") {
		t.Errorf("error does not name the actual cause (got a scheme-mismatch failure instead?): %v", err)
	}
}

// A badge carrying a peering identity is this runtime's signing identity, not
// merely something to validate and discard. Embedded mode has no peering
// option, but caller identity does not depend on peering: an embedded
// application reaches every callee through the broker and must still be able
// to state who it is.
func TestFromBadgeKeepsThePeeringIdentityForSigning(t *testing.T) {
	badgeBytes, trust := realBadgeFixture(t, workspace.Policy{ClientAuthRequired: false, PeeringIdentities: true}, "api")

	rc := &project.RuntimeConfig{}
	if err := FromBadge(badgeBytes, trust).resolve(rc, "api", "unused", time.Now()); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if rc.Identity == nil {
		t.Fatal("Identity is nil though the badge carries a peering identity")
	}
	if rc.Identity.CA == nil {
		t.Error("Identity.CA is nil")
	}
	if len(rc.Identity.Certificate.Certificate) == 0 {
		t.Error("Identity.Certificate carries no certificate bytes")
	}
}

// A domain issuing no peering identities leaves an embedded runtime with
// nothing to sign with, rather than a half-populated identity.
func TestFromBadgeWithoutPeeringIdentityResolvesNoSigningIdentity(t *testing.T) {
	badgeBytes, trust := realBadgeFixture(t, workspace.Policy{ClientAuthRequired: false, PeeringIdentities: false}, "api")

	rc := &project.RuntimeConfig{}
	if err := FromBadge(badgeBytes, trust).resolve(rc, "api", "unused", time.Now()); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if rc.Identity != nil {
		t.Error("Identity is set though this domain issues no peering identities")
	}
}
