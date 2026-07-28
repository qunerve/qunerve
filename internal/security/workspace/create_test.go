package workspace

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nats-io/jwt/v2"
	"gopkg.in/yaml.v3"

	"github.com/qunerve/qunerve/internal/security/identity"
	"github.com/qunerve/qunerve/internal/security/layout"
)

// createDomain builds a domain in a fresh temp directory and returns its root.
func createDomain(t *testing.T, policy Policy) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "example-security")
	if err := Create(CreateOptions{Name: "example-security", Root: root, Policy: policy}); err != nil {
		t.Fatalf("Create: %v", err)
	}
	return root
}

func TestCreateProducesCompleteDomain(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	dom := layout.NewDomain(root)
	dep := dom.Deployment()
	auth := dom.Authority()

	// Every path the normative layout promises, present after one command.
	for _, path := range []string{
		dom.SecurityYAML(), dom.GitIgnore(),
		auth.CACert(), auth.CAKey(),
		auth.PeeringCACert(), auth.PeeringCAKey(),
		auth.OperatorSeed(), auth.AccountSeed(),
		auth.BadgeSigningKey(), auth.BadgeSigningPub(),
		dep.DeploymentYAML(),
		dep.TrustCA(), dep.TrustPeeringCA(), dep.TrustBadgeSigningPub(),
		dep.BootstrapCreds(),
		dep.BrokerKeypair().Cert(), dep.BrokerKeypair().Key(),
		dep.BrokerOperatorJWT(), dep.BrokerSecurityYAML(),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("missing artifact: %v", err)
		}
	}

	// Both badge directories exist and are empty: security new issues no
	// identities.
	for _, k := range []layout.Kind{layout.KindSidecar, layout.KindOperator} {
		dir, err := dep.BadgeKindDir(k)
		if err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("read %s: %v", dir, err)
		}
		if len(entries) != 0 {
			t.Errorf("%s contains %d entries, want none — security new issues no badges", dir, len(entries))
		}
	}
}

func TestCreateAppliesOwnerOnlyPermissions(t *testing.T) {
	root := createDomain(t, DefaultPolicy())

	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		want := os.FileMode(layout.SecretFileMode)
		if d.IsDir() {
			want = layout.DirMode
		}
		if got := info.Mode().Perm(); got&^want != 0 {
			t.Errorf("%s has mode %#o, wider than %#o", path, got, want)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
}

func TestCreateRefusesExistingOrSymlinkedOutput(t *testing.T) {
	t.Run("non-empty directory", func(t *testing.T) {
		root := filepath.Join(t.TempDir(), "taken")
		if err := os.MkdirAll(root, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "keep.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := Create(CreateOptions{Name: "taken", Root: root, Policy: DefaultPolicy()})
		if err == nil {
			t.Fatal("Create over a non-empty directory succeeded; a domain must never be created over existing files")
		}
		if _, statErr := os.Stat(filepath.Join(root, "keep.txt")); statErr != nil {
			t.Errorf("refusal removed pre-existing content: %v", statErr)
		}
	})

	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "real")
		if err := os.MkdirAll(target, 0o700); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if err := Create(CreateOptions{Name: "link", Root: link, Policy: DefaultPolicy()}); err == nil {
			t.Fatal("Create through a symlink succeeded; it must be refused")
		}
	})
}

// A failed creation must leave nothing behind — not a partial authority, and
// not a staging directory that a later command might trip over.
func TestCreateLeavesNothingBehindOnFailure(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "bad-domain")

	err := Create(CreateOptions{
		Name:            "bad-domain",
		Root:            root,
		Policy:          DefaultPolicy(),
		CertificateSANs: []string{"not a valid san"},
	})
	if err == nil {
		t.Fatal("Create with a malformed SAN succeeded")
	}
	entries, readErr := os.ReadDir(parent)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("failed Create left %v behind, want nothing", names)
	}
}

func TestCreateWritesLoopbackCertificateByDefault(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	cert := parseCert(t, filepath.Join(root, "deployment", "broker", "keypair", "server-cert.pem"))

	if len(cert.DNSNames) != 1 || cert.DNSNames[0] != "localhost" {
		t.Errorf("DNSNames = %v, want [localhost]", cert.DNSNames)
	}
	if len(cert.IPAddresses) != 1 || cert.IPAddresses[0].String() != "127.0.0.1" {
		t.Errorf("IPAddresses = %v, want [127.0.0.1]", cert.IPAddresses)
	}
	// A server certificate carries serverAuth only: one that could also
	// authenticate as a client would blur the distinction badge verification
	// depends on.
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Errorf("ExtKeyUsage = %v, want [serverAuth] only", cert.ExtKeyUsage)
	}
}

func TestBootstrapKeypairFollowsPolicy(t *testing.T) {
	t.Run("absent when client auth is off", func(t *testing.T) {
		root := createDomain(t, DefaultPolicy())
		kp := layout.NewDomain(root).Deployment().BootstrapKeypair()
		if _, err := os.Stat(kp.Dir()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("bootstrap/keypair/ exists under a policy that does not require client certificates")
		}
	})

	t.Run("present when client auth is on", func(t *testing.T) {
		root := createDomain(t, Policy{ClientAuthRequired: true, PeeringIdentities: true})
		kp := layout.NewDomain(root).Deployment().BootstrapKeypair()
		cert := parseCert(t, kp.Cert())
		if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
			t.Errorf("ExtKeyUsage = %v, want [clientAuth] only", cert.ExtKeyUsage)
		}
		if len(cert.DNSNames)+len(cert.IPAddresses) != 0 {
			t.Errorf("bootstrap client certificate carries SANs %v/%v; a caller has no address",
				cert.DNSNames, cert.IPAddresses)
		}
	})

	// A tree whose bootstrap/keypair/ presence disagrees with its policy did
	// not come from one security new, and is refused rather than repaired.
	t.Run("unexpected keypair is refused", func(t *testing.T) {
		root := createDomain(t, DefaultPolicy())
		kp := layout.NewDomain(root).Deployment().BootstrapKeypair()
		if err := os.MkdirAll(kp.Dir(), layout.DirMode); err != nil {
			t.Fatal(err)
		}
		dom, err := Open(root)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		if err := checkArtifacts(dom); err == nil {
			t.Fatal("a bootstrap keypair present under a no-client-auth policy was accepted")
		}
	})
}

// Nothing under deployment/ may contain a filesystem path, absolute or
// relative: a domain is mounted at a different location on every host, so a
// baked-in path would be wrong everywhere but where it was created.
//
// The assertion is over structured configuration fields, not raw bytes — PEM
// and JWT payloads are base64 and legitimately contain '/'.
func TestNoStructuredFieldHoldsAPath(t *testing.T) {
	root := createDomain(t, Policy{ClientAuthRequired: true, PeeringIdentities: true})
	dep := layout.NewDomain(root).Deployment()

	for _, path := range []string{dep.DeploymentYAML(), dep.BrokerSecurityYAML()} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		walkScalars(doc, func(field string, value string) {
			if strings.ContainsAny(value, `/\`) {
				t.Errorf("%s: field %s = %q contains a path separator; locations come from the layout, never from a file",
					filepath.Base(path), field, value)
			}
		})
	}
}

func TestBrokerSecurityMatchesTrustMaterial(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	dep := layout.NewDomain(root).Deployment()

	var bs brokerSecurityDocument
	if err := decodeStrict(dep.BrokerSecurityYAML(), &bs); err != nil {
		t.Fatalf("decode broker-security.yaml: %v", err)
	}

	// system_account must be the account the operator actually names, not a
	// value that merely looks plausible.
	operatorJWT, err := os.ReadFile(dep.BrokerOperatorJWT())
	if err != nil {
		t.Fatal(err)
	}
	claims, err := jwt.DecodeOperatorClaims(string(operatorJWT))
	if err != nil {
		t.Fatalf("decode operator jwt: %v", err)
	}
	if bs.SystemAccount != claims.SystemAccount {
		t.Errorf("system_account = %q, operator JWT names %q", bs.SystemAccount, claims.SystemAccount)
	}

	// And the account JWT it names must actually be on disk.
	accountPath, err := dep.BrokerAccountJWT(bs.SystemAccount)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(accountPath); err != nil {
		t.Errorf("system account JWT missing: %v", err)
	}

	if bs.TLS.ClientAuthRequired != DefaultPolicy().ClientAuthRequired {
		t.Errorf("client_auth_required = %t, policy says %t",
			bs.TLS.ClientAuthRequired, DefaultPolicy().ClientAuthRequired)
	}
}

func TestGitIgnoreCoversEverythingButItself(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	data, err := os.ReadFile(layout.NewDomain(root).GitIgnore())
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	if !strings.Contains(body, "\n*\n") {
		t.Errorf(".gitignore does not ignore everything:\n%s", body)
	}
	if !strings.Contains(body, "!.gitignore") {
		t.Errorf(".gitignore does not exempt itself:\n%s", body)
	}
}

func TestCreateRejectsInvalidNames(t *testing.T) {
	for _, name := range []string{"", "has space", "../escape", "dot.dot", strings.Repeat("x", 65)} {
		root := filepath.Join(t.TempDir(), "domain")
		if err := Create(CreateOptions{Name: name, Root: root, Policy: DefaultPolicy()}); err == nil {
			t.Errorf("Create accepted invalid domain name %q", name)
		}
	}
}

// --- Authority and identity lifetimes ---------------------------------------

func TestAuthorityLifetimes(t *testing.T) {
	root := createDomain(t, Policy{ClientAuthRequired: true, PeeringIdentities: true})
	dom := layout.NewDomain(root)
	dep := dom.Deployment()

	ca := parseCert(t, dom.Authority().CACert())
	peeringCA := parseCert(t, dom.Authority().PeeringCACert())
	server := parseCert(t, dep.BrokerKeypair().Cert())
	bootstrapCert := parseCert(t, dep.BootstrapKeypair().Cert())

	for _, c := range []struct {
		name string
		cert *x509.Certificate
	}{{"broker CA", ca}, {"peering CA", peeringCA}} {
		got := c.cert.NotAfter.Sub(c.cert.NotBefore)
		if got < identity.CALifetime {
			t.Errorf("%s validity = %v, want at least %v", c.name, got, identity.CALifetime)
		}
	}

	// The renewable certificate is short-lived; it has a reissue command.
	if got := server.NotAfter.Sub(server.NotBefore); got > identity.LeafLifetime+2*24*3600*1e9 {
		t.Errorf("server certificate validity = %v, want about %v", got, identity.LeafLifetime)
	}

	// Bootstrap has no reissue command, so it must carry the CA's exact
	// expiry — not the same duration recomputed, which would land after the
	// CA and leave the credential outliving its own authority.
	if !bootstrapCert.NotAfter.Equal(ca.NotAfter) {
		t.Errorf("bootstrap certificate NotAfter = %s, CA NotAfter = %s; they must be the exact same instant",
			bootstrapCert.NotAfter, ca.NotAfter)
	}
	if bootstrapCert.NotAfter.After(ca.NotAfter) {
		t.Error("bootstrap certificate outlives the CA that signed it")
	}
}

func TestBootstrapCredentialOutlivesRenewalCycle(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	dom := layout.NewDomain(root)

	creds, err := os.ReadFile(dom.Deployment().BootstrapCreds())
	if err != nil {
		t.Fatal(err)
	}
	userJWT, err := jwt.ParseDecoratedJWT(creds)
	if err != nil {
		t.Fatalf("parse bootstrap creds: %v", err)
	}
	claims, err := jwt.DecodeUserClaims(userJWT)
	if err != nil {
		t.Fatalf("decode bootstrap user claims: %v", err)
	}

	ca := parseCert(t, dom.Authority().CACert())
	if claims.Expires != ca.NotAfter.Unix() {
		t.Errorf("bootstrap credential expires at %d, CA expires at %d; a domain with no bootstrap reissue "+
			"must not expire before its CA", claims.Expires, ca.NotAfter.Unix())
	}
}

// --- helpers ----------------------------------------------------------------

func parseCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("%s: no PEM block", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return cert
}

// walkScalars visits every string leaf of a decoded YAML document, reporting
// its dotted field path.
func walkScalars(node any, visit func(field, value string)) {
	var walk func(prefix string, n any)
	walk = func(prefix string, n any) {
		switch v := n.(type) {
		case map[string]any:
			for key, child := range v {
				next := key
				if prefix != "" {
					next = prefix + "." + key
				}
				walk(next, child)
			}
		case []any:
			for _, child := range v {
				walk(prefix, child)
			}
		case string:
			visit(prefix, v)
		}
	}
	walk("", node)
}

// An existing output is rejected and left exactly as it was — including an
// empty directory. Emptiness is a snapshot, not a guarantee, and a path an
// operator prepared (a mount point, a directory with an ACL) is not this
// command's to remove.
func TestCreateRefusesExistingEmptyDirectoryWithoutRemovingIt(t *testing.T) {
	root := filepath.Join(t.TempDir(), "prepared")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}

	err := Create(CreateOptions{Name: "prepared", Root: root, Policy: DefaultPolicy()})
	if err == nil {
		t.Fatal("Create over an existing empty directory succeeded; every existing output must be rejected")
	}
	if !strings.Contains(err.Error(), "already exists") {
		t.Errorf("error does not explain the refusal: %v", err)
	}

	// The directory must survive untouched: still there, still empty.
	info, statErr := os.Stat(root)
	if statErr != nil {
		t.Fatalf("refusal removed the directory it was asked not to touch: %v", statErr)
	}
	if !info.IsDir() {
		t.Fatal("refusal replaced the directory with something else")
	}
	entries, readErr := os.ReadDir(root)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if len(entries) != 0 {
		t.Errorf("refusal wrote %d entries into the directory", len(entries))
	}
}

// broker-security.yaml is never trusted for what it asserts. Each field is
// cross-checked at load against operator-signed material or the policy
// snapshot, so tampering fails when a domain is opened rather than becoming a
// broker pointed at the wrong account.
func TestOpenRejectsTamperedBrokerSecurity(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mutate  func(t *testing.T, body string) string
		wantErr error
	}{
		{
			name: "system account replaced",
			mutate: func(t *testing.T, body string) string {
				t.Helper()
				lines := strings.Split(body, "\n")
				for i, line := range lines {
					if strings.HasPrefix(line, "system_account:") {
						lines[i] = "system_account: ABADACCOUNTKEYTHATNEVERSIGNEDANYTHINGATALLXXXXXXXXXXXX"
					}
				}
				return strings.Join(lines, "\n")
			},
			wantErr: ErrTrustMismatch,
		},
		{
			name: "client auth flipped",
			mutate: func(t *testing.T, body string) string {
				t.Helper()
				return strings.Replace(body, "client_auth_required: false", "client_auth_required: true", 1)
			},
			wantErr: ErrTrustMismatch,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := createDomain(t, DefaultPolicy())
			path := layout.NewDomain(root).Deployment().BrokerSecurityYAML()

			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			edited := tc.mutate(t, string(data))
			if edited == string(data) {
				t.Fatal("test setup: broker-security.yaml was not modified")
			}
			if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
				t.Fatal(err)
			}

			_, err = Open(root)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Open err = %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// An account JWT filed under a name that is not its own subject would be
// served by the resolver for an account it does not describe.
func TestOpenRejectsMisfiledAccountJWT(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	dep := layout.NewDomain(root).Deployment()

	dom, err := Open(root)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	original, err := dep.BrokerAccountJWT(dom.AccountPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	// Refile the deployment account under a different valid-looking key.
	if err := os.Remove(original); err != nil {
		t.Fatal(err)
	}
	misfiled := filepath.Join(dep.BrokerAccountsDir(), "ANOTHERKEYENTIRELYTHATISNOTTHESUBJECTOFTHISJWTXXXXXXXX.jwt")
	if err := os.WriteFile(misfiled, data, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(root); !errors.Is(err, ErrTrustMismatch) {
		t.Fatalf("Open err = %v, want ErrTrustMismatch", err)
	}
}

// A domain serves exactly one deployment. A second deployment account means
// the tree was assembled from two domains.
func TestOpenRejectsASecondDeploymentAccount(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	dep := layout.NewDomain(root).Deployment()

	other := createDomain(t, DefaultPolicy())
	otherDom, err := Open(other)
	if err != nil {
		t.Fatal(err)
	}
	src, err := layout.NewDomain(other).Deployment().BrokerAccountJWT(otherDom.AccountPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	dst, err := dep.BrokerAccountJWT(otherDom.AccountPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(root); !errors.Is(err, ErrTrustMismatch) {
		t.Fatalf("Open err = %v, want ErrTrustMismatch", err)
	}
}

// Both account JWTs must be present at the paths their own public keys name,
// or the resolver will not find them.
func TestOpenRequiresBothAccountJWTs(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	dep := layout.NewDomain(root).Deployment()

	dom, err := Open(root)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	systemPath, err := dep.BrokerAccountJWT(dom.SystemAccountPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(systemPath); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(root); err == nil {
		t.Fatal("Open succeeded with the system account JWT missing")
	}
}

func TestValidateStagedCoversAccountJWTs(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	dom, err := Open(root)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// checkArtifacts must reach the account JWTs, not just the files named
	// directly in the layout.
	path, err := dom.Paths().Deployment().BrokerAccountJWT(dom.AccountPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkArtifacts(dom); err == nil {
		t.Fatal("checkArtifacts accepted a world-readable account JWT; it is not covering them")
	}
}

// Replacing the deployment account with one from another domain defeats every
// structural check: the filename matches its own subject, the JetStream
// limits are present, and exactly one non-system account remains. Nothing
// about the file is malformed — it simply belongs to a different authority,
// and only its issuer says so.
//
// This is the case the "second account" test misses, because that one adds
// rather than replaces. Without an issuer check the domain opens cleanly and
// NATS rejects the account at runtime, far from the cause.
func TestOpenRejectsForeignDeploymentAccount(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	dep := layout.NewDomain(root).Deployment()

	dom, err := Open(root)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ours, err := dep.BrokerAccountJWT(dom.AccountPublicKey())
	if err != nil {
		t.Fatal(err)
	}

	// A complete, well-formed account JWT from a different domain.
	other := createDomain(t, DefaultPolicy())
	otherDom, err := Open(other)
	if err != nil {
		t.Fatal(err)
	}
	otherPath, err := layout.NewDomain(other).Deployment().BrokerAccountJWT(otherDom.AccountPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := os.ReadFile(otherPath)
	if err != nil {
		t.Fatal(err)
	}

	// Replace, don't add: remove ours and file theirs under its own subject,
	// so the tree still holds exactly one deployment account.
	if err := os.Remove(ours); err != nil {
		t.Fatal(err)
	}
	replacement, err := dep.BrokerAccountJWT(otherDom.AccountPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(replacement, foreign, 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = Open(root)
	if !errors.Is(err, ErrTrustMismatch) {
		t.Fatalf("Open err = %v, want ErrTrustMismatch — a foreign account passed every structural check", err)
	}
	if !strings.Contains(err.Error(), "different security domain") {
		t.Errorf("error does not identify the cause: %v", err)
	}
}

// The system account is held to the same standard as the deployment account.
func TestOpenRejectsForeignSystemAccount(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	dep := layout.NewDomain(root).Deployment()

	dom, err := Open(root)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ourSystem, err := dep.BrokerAccountJWT(dom.SystemAccountPublicKey())
	if err != nil {
		t.Fatal(err)
	}

	other := createDomain(t, DefaultPolicy())
	otherDom, err := Open(other)
	if err != nil {
		t.Fatal(err)
	}
	otherSystemPath, err := layout.NewDomain(other).Deployment().BrokerAccountJWT(otherDom.SystemAccountPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := os.ReadFile(otherSystemPath)
	if err != nil {
		t.Fatal(err)
	}

	// Point broker-security.yaml and the operator's own claim can't both be
	// satisfied by a foreign system account, so overwrite ours in place: the
	// filename and the named system account still agree, only the issuer
	// differs.
	if err := os.WriteFile(ourSystem, foreign, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := Open(root); !errors.Is(err, ErrTrustMismatch) {
		t.Fatalf("Open err = %v, want ErrTrustMismatch", err)
	}
}
