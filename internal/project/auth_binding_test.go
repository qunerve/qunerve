package project

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"

	"github.com/qunerve/qunerve/internal/auth/layout"
	"github.com/qunerve/qunerve/internal/auth/workspace"
)

// --- ResolveAuthArg: the dual-form marker distinction ------------------

func TestResolveAuthArgDomainRootDescendsIntoDeployment(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())

	root, argWasAbsolute, err := ResolveAuthArg("/unused", domainRoot)
	if err != nil {
		t.Fatalf("ResolveAuthArg: %v", err)
	}
	if !argWasAbsolute {
		t.Error("argWasAbsolute = false for an absolute argument")
	}
	if want := filepath.Join(domainRoot, "deployment"); root != want {
		t.Errorf("root = %q, want %q", root, want)
	}
}

func TestResolveAuthArgDeploymentRootUsedDirectly(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	depRoot := filepath.Join(domainRoot, "deployment")

	root, _, err := ResolveAuthArg("/unused", depRoot)
	if err != nil {
		t.Fatalf("ResolveAuthArg: %v", err)
	}
	if root != depRoot {
		t.Errorf("root = %q, want %q", root, depRoot)
	}
}

func TestResolveAuthArgBothMarkersIsRejected(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	depRoot := filepath.Join(domainRoot, "deployment")
	// Plant a config.yaml inside the deployment root too, so the
	// directory now carries both markers at once.
	overwriteFile(t, filepath.Join(depRoot, "config.yaml"), "version: 1\ndomain: x\nroot: y\n")

	_, _, err := ResolveAuthArg("/unused", depRoot)
	if err == nil {
		t.Fatal("a directory containing both config.yaml and deployment.yaml was accepted")
	}
	if !strings.Contains(err.Error(), "both config.yaml and deployment.yaml") {
		t.Errorf("error does not name the actual cause (got a downstream failure instead?): %v", err)
	}
}

func TestResolveAuthArgNeitherMarkerIsRejected(t *testing.T) {
	empty := t.TempDir()
	if _, _, err := ResolveAuthArg("/unused", empty); err == nil {
		t.Fatal("a directory with neither marker was accepted")
	}
}

func TestResolveAuthArgIncompleteDeploymentIsRejected(t *testing.T) {
	dir := t.TempDir()
	overwriteFile(t, filepath.Join(dir, "deployment.yaml"), "not: valid\n")
	if _, _, err := ResolveAuthArg("/unused", dir); err == nil {
		t.Fatal("a deployment.yaml that fails to decode as the expected schema was accepted")
	}
}

// A deployment tree missing any single required artifact must be refused,
// even though BrokerScope resolution never reads most of these directly —
// project creation and auth configuration are where an incomplete mounted tree
// has to be caught, not the first later command that happens to need the
// missing piece.
func TestResolveAuthArgRejectsIncompleteDeploymentTreesForEveryRequiredArtifact(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remove func(dep layout.Deployment) string
	}{
		{"trust CA", func(dep layout.Deployment) string { return dep.TrustCA() }},
		{"peering CA", func(dep layout.Deployment) string { return dep.TrustPeeringCA() }},
		{"badge verifier", func(dep layout.Deployment) string { return dep.TrustBadgeSigningPub() }},
		{"bootstrap creds", func(dep layout.Deployment) string { return dep.BootstrapCreds() }},
		{"broker server certificate", func(dep layout.Deployment) string { return dep.BrokerKeypair().Cert() }},
		{"broker server key", func(dep layout.Deployment) string { return dep.BrokerKeypair().Key() }},
		{"operator JWT", func(dep layout.Deployment) string { return dep.BrokerOperatorJWT() }},
		{"broker-auth.yaml", func(dep layout.Deployment) string { return dep.BrokerAuthYAML() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
			dep := layout.NewDeployment(filepath.Join(domainRoot, "deployment"))
			path := tc.remove(dep)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}

			_, _, err := ResolveAuthArg("/unused", domainRoot)
			if err == nil {
				t.Fatalf("a deployment tree missing %s was accepted", path)
			}
			if !strings.Contains(err.Error(), filepath.Base(path)) {
				t.Errorf("error does not name the missing artifact %s: %v", path, err)
			}
		})
	}
}

func TestResolveAuthArgRejectsMissingBadgeDirectories(t *testing.T) {
	for _, kind := range []layout.Kind{layout.KindSidecar, layout.KindOperator} {
		t.Run(string(kind), func(t *testing.T) {
			domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
			dep := layout.NewDeployment(filepath.Join(domainRoot, "deployment"))
			dir, err := dep.BadgeKindDir(kind)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}

			if _, _, err := ResolveAuthArg("/unused", domainRoot); err == nil {
				t.Fatalf("a deployment tree missing the %s badge directory was accepted", kind)
			}
		})
	}
}

// Neither deployment.yaml nor broker-auth.yaml names the deployment
// account's public key, so its JWT can't be checked by exact path the way
// the system account's is — only that broker/accounts/ holds both.
func TestResolveAuthArgRejectsMissingDeploymentAccountJWT(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	dep := layout.NewDeployment(filepath.Join(domainRoot, "deployment"))
	entries, err := os.ReadDir(dep.BrokerAccountsDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("test setup: expected exactly 2 account JWTs in a fresh domain, found %d", len(entries))
	}
	if err := os.Remove(filepath.Join(dep.BrokerAccountsDir(), entries[0].Name())); err != nil {
		t.Fatal(err)
	}

	if _, _, err := ResolveAuthArg("/unused", domainRoot); err == nil {
		t.Fatal("a deployment tree with only one account JWT (the deployment account's missing) was accepted")
	}
}

func TestResolveAuthArgRejectsMissingBootstrapKeypairWhenPolicyRequiresIt(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.Policy{ClientAuthRequired: true, PeeringIdentities: true})
	dep := layout.NewDeployment(filepath.Join(domainRoot, "deployment"))
	if err := os.RemoveAll(dep.BootstrapKeypair().Dir()); err != nil {
		t.Fatal(err)
	}

	if _, _, err := ResolveAuthArg("/unused", domainRoot); err == nil {
		t.Fatal("a deployment tree missing bootstrap/keypair/ under a policy that requires client authentication was accepted")
	}
}

// --- validateAccountJWTs: filename, subject, issuer, and limits, not a bare count ---

// A bare count of *.jwt files previously accepted this: the real
// deployment account JWT replaced by a garbage file merely named like one,
// leaving a system account and nothing that is actually a deployment
// account.
func TestValidateAccountJWTsRejectsAGarbageFileNamedLikeAnAccountJWT(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	dep := layout.NewDeployment(filepath.Join(domainRoot, "deployment"))

	opClaims := mustDecodeOperatorClaims(t, dep)
	entries, err := os.ReadDir(dep.BrokerAccountsDir())
	if err != nil {
		t.Fatal(err)
	}
	removed := false
	for _, e := range entries {
		name, ok := accountJWTName(e.Name())
		if ok && name != opClaims.SystemAccount {
			if err := os.Remove(filepath.Join(dep.BrokerAccountsDir(), e.Name())); err != nil {
				t.Fatal(err)
			}
			removed = true
		}
	}
	if !removed {
		t.Fatal("test setup: no deployment account JWT found to remove")
	}
	overwriteFile(t, filepath.Join(dep.BrokerAccountsDir(), "dummy.jwt"), "not a jwt")

	if _, _, err := ResolveAuthArg("/unused", domainRoot); err == nil {
		t.Fatal("a system account JWT plus a garbage dummy.jwt, with no real deployment account, was accepted")
	}
}

// A third, legitimately-issued account JWT — signed by the real operator,
// correctly filed under its own subject — must still be refused: a
// deployment serves exactly one deployment account, and a bare count would
// have accepted this as readily as the real pair.
func TestValidateAccountJWTsRejectsAnExtraLegitimateDeploymentAccount(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	dom := layout.NewDomain(domainRoot)
	dep := dom.Deployment()

	operatorSeed := mustReadFile(t, dom.Authority().OperatorSeed())
	opKP, err := nkeys.FromSeed(operatorSeed)
	if err != nil {
		t.Fatal(err)
	}
	acctKP, err := nkeys.CreateAccount()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := acctKP.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	claims := jwt.NewAccountClaims(pub)
	claims.Limits.JetStreamLimits.DiskStorage = 1
	token, err := claims.Encode(opKP)
	if err != nil {
		t.Fatal(err)
	}
	path, err := dep.BrokerAccountJWT(pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := ResolveAuthArg("/unused", domainRoot); err == nil {
		t.Fatal("a third, legitimately-issued account JWT (a second deployment account) was accepted")
	}
}

func mustDecodeOperatorClaims(t *testing.T, dep layout.Deployment) *jwt.OperatorClaims {
	t.Helper()
	data := mustReadFile(t, dep.BrokerOperatorJWT())
	claims, err := jwt.DecodeOperatorClaims(string(data))
	if err != nil {
		t.Fatal(err)
	}
	return claims
}

// --- validateDeploymentLayout: type, not merely presence ---------------------

// A directory sitting where a required file belongs previously satisfied a
// bare existence check.
func TestValidateDeploymentLayoutRejectsADirectoryWhereAFileBelongs(t *testing.T) {
	for _, tc := range []struct {
		name string
		path func(dep layout.Deployment) string
	}{
		{"bootstrap.creds", func(dep layout.Deployment) string { return dep.BootstrapCreds() }},
		{"server-key.pem", func(dep layout.Deployment) string { return dep.BrokerKeypair().Key() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
			dep := layout.NewDeployment(filepath.Join(domainRoot, "deployment"))
			path := tc.path(dep)

			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}

			if _, _, err := ResolveAuthArg("/unused", domainRoot); err == nil {
				t.Fatalf("a directory named %s in place of the required file was accepted", filepath.Base(path))
			}
		})
	}
}

// A file sitting where a required directory belongs previously satisfied a
// bare existence check too.
func TestValidateDeploymentLayoutRejectsAFileWhereABadgeDirectoryBelongs(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	dep := layout.NewDeployment(filepath.Join(domainRoot, "deployment"))
	dir, err := dep.BadgeKindDir(layout.KindSidecar)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	overwriteFile(t, dir, "not a directory")

	if _, _, err := ResolveAuthArg("/unused", domainRoot); err == nil {
		t.Fatal("a plain file named sidecar/ in place of the required badge directory was accepted")
	}
}

func TestResolveAuthArgRelativeIsResolvedAgainstInvocationDir(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	invocationDir := filepath.Dir(domainRoot)
	rel := filepath.Base(domainRoot)

	root, argWasAbsolute, err := ResolveAuthArg(invocationDir, rel)
	if err != nil {
		t.Fatalf("ResolveAuthArg: %v", err)
	}
	if argWasAbsolute {
		t.Error("argWasAbsolute = true for a relative argument")
	}
	if want := filepath.Join(domainRoot, "deployment"); root != want {
		t.Errorf("root = %q, want %q", root, want)
	}
}

func TestResolveAuthArgEmptyIsRejected(t *testing.T) {
	if _, _, err := ResolveAuthArg("/unused", ""); err == nil {
		t.Fatal("an empty --auth argument was accepted")
	}
}

// --- RebaseRoot: what auth.yaml's root field stores ---------------------

func TestRebaseRootAbsoluteArgIsStoredAbsolute(t *testing.T) {
	got, err := RebaseRoot("/project", "/var/run/qunerve/deployment", true)
	if err != nil {
		t.Fatalf("RebaseRoot: %v", err)
	}
	if got != "/var/run/qunerve/deployment" {
		t.Errorf("got %q, want the absolute deployment root unchanged", got)
	}
}

// Project creation with a relative auth argument creates the project directory,
// so root must be
// stored as ../example-security/deployment, not the argument as given.
func TestRebaseRootRelativeArgIsRebasedOntoProjectDir(t *testing.T) {
	got, err := RebaseRoot("/work/example", "/work/example-security/deployment", false)
	if err != nil {
		t.Fatalf("RebaseRoot: %v", err)
	}
	if want := filepath.Join("..", "example-security", "deployment"); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
