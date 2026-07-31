package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qunerve/qunerve/internal/auth/layout"
)

// configOnlyDomain writes a bare authority.yaml declaration into a fresh
// directory, the config-only state CreateFromDeclaration accepts.
func configOnlyDomain(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "authority.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

const validConfigOnlyBody = "version: 1\nname: example-security\nmode: local\n" +
	"tls:\n  broker:\n    client_auth_required: false\n  peering:\n    identities_enabled: true\n" +
	"broker:\n  certificate_sans:\n    - localhost\n    - 127.0.0.1\n"

func TestCreateFromDeclarationGeneratesAComparableDomain(t *testing.T) {
	dir := configOnlyDomain(t, validConfigOnlyBody)

	if err := CreateFromDeclaration(dir); err != nil {
		t.Fatalf("CreateFromDeclaration: %v", err)
	}

	dom, err := Open(dir)
	if err != nil {
		t.Fatalf("Open after CreateFromDeclaration: %v", err)
	}
	if dom.Name != "example-security" {
		t.Errorf("Name = %q, want example-security", dom.Name)
	}
	if dom.Policy != (Policy{ClientAuthRequired: false, PeeringIdentities: true}) {
		t.Errorf("Policy = %+v, unexpected", dom.Policy)
	}

	entries, err := os.ReadDir(filepath.Dir(dir))
	if err != nil {
		t.Fatalf("read declaration parent: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "."+filepath.Base(dir)+".staging-") {
			t.Errorf("successful declaration left staging directory %s", entry.Name())
		}
	}
}

func TestCreateFromDeclarationRefusesIssuedArtifacts(t *testing.T) {
	dir := configOnlyDomain(t, validConfigOnlyBody)
	if err := CreateFromDeclaration(dir); err != nil {
		t.Fatalf("CreateFromDeclaration: %v", err)
	}

	if err := CreateFromDeclaration(dir); err == nil {
		t.Fatal("CreateFromDeclaration ran again against an already-generated domain")
	}
}

func TestCreateFromDeclarationRefusesAPartialSubtree(t *testing.T) {
	dir := configOnlyDomain(t, validConfigOnlyBody)
	// Simulate an interruption between the two subtree publications: only
	// authority/ exists.
	if err := os.Mkdir(filepath.Join(dir, "authority"), layout.DirMode); err != nil {
		t.Fatal(err)
	}

	if err := CreateFromDeclaration(dir); err == nil {
		t.Fatal("CreateFromDeclaration silently resumed a partially generated domain")
	}
	if _, err := os.Stat(filepath.Join(dir, "bundle")); err == nil {
		t.Error("CreateFromDeclaration generated bundle/ against a refused state")
	}
}

func TestCreateFromDeclarationRefusesUnrecognizedContent(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "authority.yaml"), []byte(validConfigOnlyBody), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "extra.txt"), []byte("stray"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := CreateFromDeclaration(dir); err == nil {
		t.Fatal("CreateFromDeclaration accepted a directory with an unrecognized extra entry")
	}
}
