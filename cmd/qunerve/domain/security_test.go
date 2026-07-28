package domain

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qunerve/qunerve/internal/security/layout"
	"github.com/qunerve/qunerve/internal/security/workspace"
)

// Flags written after the domain name must take effect. flag.FlagSet stops
// parsing at the first non-flag token, so the obvious implementation silently
// drops them — and a dropped policy flag produces a domain whose immutable
// settings are wrong, with nothing to indicate it.
func TestNewAppliesFlagsAfterTheDomainName(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "mtls-domain")

	if err := Run([]string{"new", "mtls-domain", "--output", root, "--client-auth-required", "--no-peering-identities"}); err != nil {
		t.Fatalf("security new: %v", err)
	}

	dom, err := workspace.Open(root)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	want := workspace.Policy{ClientAuthRequired: true, PeeringIdentities: false}
	if dom.Policy != want {
		t.Fatalf("policy = %+v, want %+v — flags after the domain name were dropped", dom.Policy, want)
	}
	if _, err := os.Stat(layout.NewDomain(root).Deployment().BootstrapKeypair().Dir()); err != nil {
		t.Errorf("bootstrap keypair missing under --client-auth-required: %v", err)
	}
}

// TestNewSanFlagAddsToTheDefaultCertificateSANs proves --san is additive,
// not a replacement: a domain reached by a service DNS name (e.g. a
// container's "nats") still needs the loopback names a local client also
// dials it by.
func TestNewSanFlagAddsToTheDefaultCertificateSANs(t *testing.T) {
	root := filepath.Join(t.TempDir(), "example-security")
	if err := Run([]string{"new", "example-security", "--output", root, "--san", "nats"}); err != nil {
		t.Fatalf("security new: %v", err)
	}

	dep := layout.NewDomain(root).Deployment()
	certPEM, err := os.ReadFile(dep.BrokerKeypair().Cert())
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		t.Fatal("broker certificate is not valid PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse broker certificate: %v", err)
	}

	for _, want := range []string{"nats", "localhost"} {
		found := false
		for _, got := range cert.DNSNames {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("broker certificate DNS SANs = %v, want it to include %q", cert.DNSNames, want)
		}
	}
}

func TestNewDefaultsToLoopbackAndPeeringIdentities(t *testing.T) {
	root := filepath.Join(t.TempDir(), "example-security")
	if err := Run([]string{"new", "example-security", "--output", root}); err != nil {
		t.Fatalf("security new: %v", err)
	}

	dom, err := workspace.Open(root)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if dom.Policy != workspace.DefaultPolicy() {
		t.Errorf("policy = %+v, want the default %+v", dom.Policy, workspace.DefaultPolicy())
	}
}

func TestNewRejectsMalformedInvocations(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"no name", []string{"new"}},
		{"flag in place of the name", []string{"new", "--client-auth-required"}},
		{"two names", []string{"new", "one", "two"}},
		{"invalid name", []string{"new", "bad name"}},
		{"unknown subcommand", []string{"sync"}},
		{"no subcommand", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := Run(tc.args); err == nil {
				t.Fatalf("Run(%q) succeeded, want an error", tc.args)
			}
		})
	}
}

// A domain is never created over an existing one: silently replacing an
// authority would invalidate every badge already issued from it.
func TestNewRefusesAnExistingDomain(t *testing.T) {
	root := filepath.Join(t.TempDir(), "example-security")
	if err := Run([]string{"new", "example-security", "--output", root}); err != nil {
		t.Fatalf("first create: %v", err)
	}

	err := Run([]string{"new", "example-security", "--output", root})
	if err == nil {
		t.Fatal("second create over the same path succeeded")
	}
	if !strings.Contains(err.Error(), "not empty") {
		t.Errorf("error does not explain the refusal: %v", err)
	}

	// The original domain is still intact and openable.
	if _, err := workspace.Open(root); err != nil {
		t.Errorf("refused create damaged the existing domain: %v", err)
	}
}

// Full domain-side lifecycle from the CLI entry point: create, issue a
// batch, reissue the certificate, reissue a badge, and read status —
// exercising the same Run() dispatch a real invocation uses.
func TestDomainLifecycleThroughRun(t *testing.T) {
	root := filepath.Join(t.TempDir(), "example-security")
	if err := Run([]string{"new", "example-security", "--output", root}); err != nil {
		t.Fatalf("security new: %v", err)
	}

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	if err := Run([]string{"badge", "new", "sidecar", "api", "worker"}); err != nil {
		t.Fatalf("badge new: %v", err)
	}
	if err := Run([]string{"badge", "new", "operator", "local"}); err != nil {
		t.Fatalf("badge new operator: %v", err)
	}
	if err := Run([]string{"cert", "reissue"}); err != nil {
		t.Fatalf("cert reissue: %v", err)
	}
	if err := Run([]string{"badge", "reissue", "sidecar", "api"}); err != nil {
		t.Fatalf("badge reissue: %v", err)
	}
	if err := Run([]string{"status"}); err != nil {
		t.Fatalf("status: %v", err)
	}
	if err := Run([]string{"badge", "reissue", "sidecar", "ghost"}); err == nil {
		t.Fatal("reissuing a nonexistent badge succeeded")
	}
}

// security status must never fail merely because a writing command would
// refuse — a policy mismatch is exactly the case it exists to explain.
func TestStatusReportsRatherThanFailsOnPolicyMismatch(t *testing.T) {
	root := filepath.Join(t.TempDir(), "example-security")
	if err := Run([]string{"new", "example-security", "--output", root}); err != nil {
		t.Fatal(err)
	}
	securityYAML := filepath.Join(root, "security.yaml")
	data, err := os.ReadFile(securityYAML)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(data), "client_auth_required: false", "client_auth_required: true", 1)
	if err := os.WriteFile(securityYAML, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}

	wd, _ := os.Getwd()
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	if err := Run([]string{"status"}); err != nil {
		t.Fatalf("status failed on a policy mismatch instead of reporting it: %v", err)
	}
	// A writing command must still refuse.
	if err := Run([]string{"badge", "new", "sidecar", "api"}); err == nil {
		t.Fatal("badge new succeeded despite the policy mismatch")
	}
}

// The deadlock this correction closes, exercised through the real CLI
// dispatch rather than the workspace package directly: `qunerve security
// cert reissue` must repair a domain whose broker keypair and its previous/
// backup are both invalid, even though every other writing command (and the
// conservative recovery they share) refuses to touch it.
func TestCertReissueRepairsAnUnrepairableKeypairThroughRun(t *testing.T) {
	root := filepath.Join(t.TempDir(), "example-security")
	if err := Run([]string{"new", "example-security", "--output", root}); err != nil {
		t.Fatalf("security new: %v", err)
	}

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(root); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	dep := layout.NewDomain(root).Deployment()
	kp := dep.BrokerKeypair()
	prev := dep.BrokerKeypairPrevious()

	// Corrupt the live keypair and give it an equally corrupt previous/ —
	// the state no writing command's conservative recovery can get past.
	for _, path := range []string{kp.Cert(), kp.Key()} {
		if err := os.WriteFile(path, []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(prev.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{prev.Cert(), prev.Key()} {
		if err := os.WriteFile(path, []byte("also not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Confirm badge new — an ordinary writing command — is blocked by this
	// state, establishing that the domain really is stuck without the fix.
	if err := Run([]string{"badge", "new", "sidecar", "api"}); err == nil {
		t.Fatal("test setup: badge new succeeded despite a fully corrupted broker keypair")
	}

	if err := Run([]string{"cert", "reissue"}); err != nil {
		t.Fatalf("cert reissue did not repair the domain: %v", err)
	}

	if _, err := os.Stat(prev.Dir()); err == nil {
		t.Error("keypair.previous/ was left behind after repair")
	}
	if _, err := os.Stat(dep.BrokerKeypairStaged().Dir()); err == nil {
		t.Error("keypair.staged/ was left behind after repair")
	}

	// The domain is fully usable again, through the normal conservative path
	// every other command takes.
	if err := Run([]string{"badge", "new", "sidecar", "api"}); err != nil {
		t.Fatalf("badge new still failed after cert reissue repaired the domain: %v", err)
	}
}
