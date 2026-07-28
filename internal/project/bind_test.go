package project

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"

	"github.com/qunerve/qunerve/internal/security/layout"
	"github.com/qunerve/qunerve/internal/security/workspace"
)

// --- ResolveSecurityArg: the dual-form marker distinction ------------------

func TestResolveSecurityArgDomainRootDescendsIntoDeployment(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())

	root, argWasAbsolute, err := ResolveSecurityArg("/unused", domainRoot)
	if err != nil {
		t.Fatalf("ResolveSecurityArg: %v", err)
	}
	if !argWasAbsolute {
		t.Error("argWasAbsolute = false for an absolute argument")
	}
	if want := filepath.Join(domainRoot, "deployment"); root != want {
		t.Errorf("root = %q, want %q", root, want)
	}
}

func TestResolveSecurityArgDeploymentRootUsedDirectly(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	depRoot := filepath.Join(domainRoot, "deployment")

	root, _, err := ResolveSecurityArg("/unused", depRoot)
	if err != nil {
		t.Fatalf("ResolveSecurityArg: %v", err)
	}
	if root != depRoot {
		t.Errorf("root = %q, want %q", root, depRoot)
	}
}

func TestResolveSecurityArgBothMarkersIsRejected(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	depRoot := filepath.Join(domainRoot, "deployment")
	// Plant a security.yaml inside the deployment root too, so the
	// directory now carries both markers at once.
	overwriteFile(t, filepath.Join(depRoot, "security.yaml"), "version: 1\ndomain: x\nroot: y\n")

	_, _, err := ResolveSecurityArg("/unused", depRoot)
	if err == nil {
		t.Fatal("a directory containing both security.yaml and deployment.yaml was accepted")
	}
	if !strings.Contains(err.Error(), "both security.yaml and deployment.yaml") {
		t.Errorf("error does not name the actual cause (got a downstream failure instead?): %v", err)
	}
}

func TestResolveSecurityArgNeitherMarkerIsRejected(t *testing.T) {
	empty := t.TempDir()
	if _, _, err := ResolveSecurityArg("/unused", empty); err == nil {
		t.Fatal("a directory with neither marker was accepted")
	}
}

func TestResolveSecurityArgIncompleteDeploymentIsRejected(t *testing.T) {
	dir := t.TempDir()
	overwriteFile(t, filepath.Join(dir, "deployment.yaml"), "not: valid\n")
	if _, _, err := ResolveSecurityArg("/unused", dir); err == nil {
		t.Fatal("a deployment.yaml that fails to decode as the expected schema was accepted")
	}
}

// A deployment tree missing any single required artifact must be refused,
// even though BrokerScope resolution never reads most of these directly —
// deployment new and deployment bind are where an incomplete mounted tree
// has to be caught, not the first later command that happens to need the
// missing piece.
func TestResolveSecurityArgRejectsIncompleteDeploymentTreesForEveryRequiredArtifact(t *testing.T) {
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
		{"broker-security.yaml", func(dep layout.Deployment) string { return dep.BrokerSecurityYAML() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
			dep := layout.NewDeployment(filepath.Join(domainRoot, "deployment"))
			path := tc.remove(dep)
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}

			_, _, err := ResolveSecurityArg("/unused", domainRoot)
			if err == nil {
				t.Fatalf("a deployment tree missing %s was accepted", path)
			}
			if !strings.Contains(err.Error(), filepath.Base(path)) {
				t.Errorf("error does not name the missing artifact %s: %v", path, err)
			}
		})
	}
}

func TestResolveSecurityArgRejectsMissingBadgeDirectories(t *testing.T) {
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

			if _, _, err := ResolveSecurityArg("/unused", domainRoot); err == nil {
				t.Fatalf("a deployment tree missing the %s badge directory was accepted", kind)
			}
		})
	}
}

// Neither deployment.yaml nor broker-security.yaml names the deployment
// account's public key, so its JWT can't be checked by exact path the way
// the system account's is — only that broker/accounts/ holds both.
func TestResolveSecurityArgRejectsMissingDeploymentAccountJWT(t *testing.T) {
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

	if _, _, err := ResolveSecurityArg("/unused", domainRoot); err == nil {
		t.Fatal("a deployment tree with only one account JWT (the deployment account's missing) was accepted")
	}
}

func TestResolveSecurityArgRejectsMissingBootstrapKeypairWhenPolicyRequiresIt(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.Policy{ClientAuthRequired: true, PeeringIdentities: true})
	dep := layout.NewDeployment(filepath.Join(domainRoot, "deployment"))
	if err := os.RemoveAll(dep.BootstrapKeypair().Dir()); err != nil {
		t.Fatal(err)
	}

	if _, _, err := ResolveSecurityArg("/unused", domainRoot); err == nil {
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

	if _, _, err := ResolveSecurityArg("/unused", domainRoot); err == nil {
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

	if _, _, err := ResolveSecurityArg("/unused", domainRoot); err == nil {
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

			if _, _, err := ResolveSecurityArg("/unused", domainRoot); err == nil {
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

	if _, _, err := ResolveSecurityArg("/unused", domainRoot); err == nil {
		t.Fatal("a plain file named sidecar/ in place of the required badge directory was accepted")
	}
}

func TestResolveSecurityArgRelativeIsResolvedAgainstInvocationDir(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	invocationDir := filepath.Dir(domainRoot)
	rel := filepath.Base(domainRoot)

	root, argWasAbsolute, err := ResolveSecurityArg(invocationDir, rel)
	if err != nil {
		t.Fatalf("ResolveSecurityArg: %v", err)
	}
	if argWasAbsolute {
		t.Error("argWasAbsolute = true for a relative argument")
	}
	if want := filepath.Join(domainRoot, "deployment"); root != want {
		t.Errorf("root = %q, want %q", root, want)
	}
}

func TestResolveSecurityArgEmptyIsRejected(t *testing.T) {
	if _, _, err := ResolveSecurityArg("/unused", ""); err == nil {
		t.Fatal("an empty --security argument was accepted")
	}
}

// --- RebaseRoot: what security.yaml's root field stores ---------------------

func TestRebaseRootAbsoluteArgIsStoredAbsolute(t *testing.T) {
	got, err := RebaseRoot("/project", "/var/run/qunerve/deployment", true)
	if err != nil {
		t.Fatalf("RebaseRoot: %v", err)
	}
	if got != "/var/run/qunerve/deployment" {
		t.Errorf("got %q, want the absolute deployment root unchanged", got)
	}
}

// `deployment new example --security ./example-security` creates ./example/,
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

// --- Bind ---------------------------------------------------------------

// The shape of a fresh clone: qunerve.yaml is committed, security.yaml is
// not, sidecars/ may already have declarations with no badges yet.
func gitCloneShapedProject(t *testing.T, mode SecurityMode, clientURL string) string {
	t.Helper()
	dir := t.TempDir()
	qunerveYAML := "version: 1\nname: example\nsecurity: " + string(mode) + "\nbroker:\n  client_url: " + clientURL + "\n"
	if err := os.WriteFile(filepath.Join(dir, "qunerve.yaml"), []byte(qunerveYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sidecars"), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestBindWritesSecurityYAMLAndTheProjectStarts(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	dir := gitCloneShapedProject(t, SecurityRequired, "tls://127.0.0.1:4222")

	if err := Bind(BindOptions{ProjectDir: dir, SecurityArg: domainRoot, InvocationDir: dir}); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	if _, err := Load(dir, BrokerScope(), time.Now()); err != nil {
		t.Fatalf("Load after Bind: %v", err)
	}
}

func TestBindRejectsAlreadyBoundProject(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	dir := gitCloneShapedProject(t, SecurityRequired, "tls://127.0.0.1:4222")
	overwriteFile(t, filepath.Join(dir, "security.yaml"), "version: 1\ndomain: x\nroot: y\n")

	err := Bind(BindOptions{ProjectDir: dir, SecurityArg: domainRoot, InvocationDir: dir})
	if err == nil {
		t.Fatal("Bind overwrote an existing security.yaml")
	}
	if !strings.Contains(err.Error(), "already bound") {
		t.Errorf("error does not explain the refusal: %v", err)
	}
}

func TestBindRejectsProjectWithNoQunerveYAML(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	dir := t.TempDir()

	if err := Bind(BindOptions{ProjectDir: dir, SecurityArg: domainRoot, InvocationDir: dir}); err == nil {
		t.Fatal("Bind ran inside a directory with no qunerve.yaml")
	}
}

func TestBindRejectsSecurityNoneProjectNamingTheFix(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	dir := gitCloneShapedProject(t, SecurityNone, "nats://127.0.0.1:4222")

	err := Bind(BindOptions{ProjectDir: dir, SecurityArg: domainRoot, InvocationDir: dir})
	if err == nil {
		t.Fatal("Bind silently promoted a security: none project")
	}
	if !strings.Contains(err.Error(), "security: required") {
		t.Errorf("error does not name the fix: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "security.yaml")); statErr == nil {
		t.Error("Bind wrote security.yaml for a security: none project")
	}
}

// Bind touches nothing but security.yaml.
func TestBindTouchesOnlySecurityYAML(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	dir := gitCloneShapedProject(t, SecurityRequired, "tls://127.0.0.1:4222")
	writeSidecar(t, dir, "api")
	before := mustReadFile(t, filepath.Join(dir, "qunerve.yaml"))
	beforeSidecar := mustReadFile(t, filepath.Join(dir, "sidecars", "api.yaml"))

	if err := Bind(BindOptions{ProjectDir: dir, SecurityArg: domainRoot, InvocationDir: dir}); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	if got := mustReadFile(t, filepath.Join(dir, "qunerve.yaml")); string(got) != string(before) {
		t.Error("Bind modified qunerve.yaml")
	}
	if got := mustReadFile(t, filepath.Join(dir, "sidecars", "api.yaml")); string(got) != string(beforeSidecar) {
		t.Error("Bind modified an existing sidecar declaration")
	}
}

// A --security argument that resolves and decodes but does not actually
// verify — here, a broker certificate that does not cover the project's
// declared host — must not leave a broken security.yaml behind.
// Bind validates the candidate binding before it ever reaches the real
// project: a client_url the domain's certificate does not cover must never
// leave a security.yaml on disk, not even briefly.
func TestBindNeverWritesSecurityYAMLWhenVerificationFails(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	dir := gitCloneShapedProject(t, SecurityRequired, "tls://not-a-configured-san.internal:4222")

	err := Bind(BindOptions{ProjectDir: dir, SecurityArg: domainRoot, InvocationDir: dir})
	if err == nil {
		t.Fatal("Bind accepted a client_url the domain's certificate does not cover")
	}
	if _, statErr := os.Stat(filepath.Join(dir, "security.yaml")); statErr == nil {
		t.Error("Bind wrote security.yaml despite failing its own pre-publish verification")
	}
}

// Bind's pre-publish validation must use the real project directory, not
// an approximation of it: a security domain vendored as a subdirectory of
// the project itself resolves correctly only when validated against the
// project's own real tree, since a sibling stand-in directory would not
// contain that subdirectory at all.
func TestBindValidatesARootNestedBeneathTheProject(t *testing.T) {
	dir := gitCloneShapedProject(t, SecurityRequired, "tls://127.0.0.1:4222")
	domainRoot := filepath.Join(dir, "vendored-security")
	if err := workspace.Create(workspace.CreateOptions{
		Name: "vendored-security", Root: domainRoot, Policy: workspace.DefaultPolicy(),
	}); err != nil {
		t.Fatalf("create nested domain: %v", err)
	}

	if err := Bind(BindOptions{
		ProjectDir: dir, SecurityArg: "./vendored-security", InvocationDir: dir,
	}); err != nil {
		t.Fatalf("Bind with a --security root nested inside the project: %v", err)
	}
	if _, err := Load(dir, BrokerScope(), time.Now()); err != nil {
		t.Fatalf("Load after binding to a nested root: %v", err)
	}
}

// The same soundness requirement, reached through a symlink inside the
// project rather than a real subdirectory: a sibling stand-in directory
// would not contain the symlink either.
func TestBindValidatesARootReachedThroughASymlinkBeneathTheProject(t *testing.T) {
	dir := gitCloneShapedProject(t, SecurityRequired, "tls://127.0.0.1:4222")
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	link := filepath.Join(dir, "linked-security")
	if err := os.Symlink(domainRoot, link); err != nil {
		t.Fatal(err)
	}

	if err := Bind(BindOptions{
		ProjectDir: dir, SecurityArg: "./linked-security", InvocationDir: dir,
	}); err != nil {
		t.Fatalf("Bind with a --security root reached through a symlink inside the project: %v", err)
	}
	if _, err := Load(dir, BrokerScope(), time.Now()); err != nil {
		t.Fatalf("Load after binding through a symlinked root: %v", err)
	}
}

// writeTempThenLinkNoReplace is the mechanism that keeps Bind's own
// alreadyBound check from being a mere TOCTOU formality: even calling it
// directly against a path that gained a file after such a check must
// refuse to replace it, and the earlier content must survive untouched.
func TestWriteTempThenLinkNoReplaceRefusesAnExistingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "security.yaml")
	winner := "version: 1\ndomain: someone-else\nroot: /nowhere\n"
	overwriteFile(t, path, winner)

	err := writeTempThenLinkNoReplace(path, []byte("version: 1\ndomain: example-security\nroot: /elsewhere\n"), 0o600)
	if err == nil {
		t.Fatal("writeTempThenLinkNoReplace overwrote an existing file")
	}
	if !errors.Is(err, os.ErrExist) {
		t.Errorf("err = %v, want one that wraps os.ErrExist", err)
	}
	if got := mustReadFile(t, path); string(got) != winner {
		t.Errorf("file was modified; want the pre-existing content to survive unchanged, got:\n%s", got)
	}
}

// A relative --security argument produces a root that resolves from the
// project, not from wherever deployment bind happened to be invoked.
func TestBindRelativeSecurityArgResolvesFromProjectNotWorkingDirectory(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	parent := filepath.Dir(domainRoot)
	dir := filepath.Join(parent, "example")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	qunerveYAML := "version: 1\nname: example\nsecurity: required\nbroker:\n  client_url: tls://127.0.0.1:4222\n"
	if err := os.WriteFile(filepath.Join(dir, "qunerve.yaml"), []byte(qunerveYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sidecars"), 0o700); err != nil {
		t.Fatal(err)
	}

	rel := "../" + filepath.Base(domainRoot)
	if err := Bind(BindOptions{ProjectDir: dir, SecurityArg: rel, InvocationDir: dir}); err != nil {
		t.Fatalf("Bind: %v", err)
	}

	elsewhere := t.TempDir()
	wd, _ := os.Getwd()
	if err := os.Chdir(elsewhere); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	if _, err := Load(dir, BrokerScope(), time.Now()); err != nil {
		t.Fatalf("Load from an unrelated working directory: %v", err)
	}
}

func TestBindResolveSecurityArgSentinelErrors(t *testing.T) {
	// Sanity check that Bind's own project-shape errors are not confused
	// with ResolveSecurityArg's: a project missing qunerve.yaml entirely is
	// refused before --security is even inspected.
	dir := t.TempDir()
	err := Bind(BindOptions{ProjectDir: dir, SecurityArg: "/does/not/exist", InvocationDir: dir})
	if err == nil || errors.Is(err, ErrSecurityBindingMissing) {
		t.Fatalf("err = %v, want a missing-qunerve.yaml error, not ErrSecurityBindingMissing", err)
	}
}
