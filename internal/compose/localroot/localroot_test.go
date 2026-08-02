package localroot

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/auth/workspace"
	"github.com/qunerve/qunerve/internal/project"
)

// newApplicationDir creates a fresh application directory named base
// (for example, "amazon") inside a temporary parent directory.
func newApplicationDir(t *testing.T, base string) string {
	t.Helper()
	parent := t.TempDir()
	dir := filepath.Join(parent, base)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestNewCreatesADefaultQunerveChild(t *testing.T) {
	app := newApplicationDir(t, "amazon")

	if err := NewProject(NewProjectOptions{ParentDir: app}); err != nil {
		t.Fatalf("New: %v", err)
	}

	root := filepath.Join(app, "qunerve")
	for _, path := range []string{
		filepath.Join(root, ".gitignore"),
		filepath.Join(root, ".qunerve"),
		filepath.Join(root, "project", "qunerve.yaml"),
		filepath.Join(root, "project", "broker", "broker.conf"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("expected %s to exist: %v", path, err)
		}
	}
	for _, path := range []string{
		filepath.Join(root, "auth"),
		filepath.Join(root, "project", "auth.yaml"),
	} {
		if _, err := os.Stat(path); err == nil {
			t.Errorf("New created %s, which it must not", path)
		}
	}

	body, err := os.ReadFile(filepath.Join(root, "project", "qunerve.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "name: amazon") {
		t.Errorf("project name was not derived from the parent directory: %s", body)
	}
	if !strings.Contains(string(body), "auth: none") {
		t.Errorf("qunerve.yaml does not declare auth: none:\n%s", body)
	}
}

func TestNewWithAnExplicitName(t *testing.T) {
	app := newApplicationDir(t, "amazon")

	if err := NewProject(NewProjectOptions{Name: "infrastructure", ParentDir: app}); err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := os.Stat(filepath.Join(app, "infrastructure", "project", "qunerve.yaml")); err != nil {
		t.Errorf("expected named child to exist: %v", err)
	}
	if _, err := os.Stat(filepath.Join(app, "qunerve")); err == nil {
		t.Error("New also created the default-named child")
	}
}

func TestNewLeavesNoTargetWhenStagedCreationFails(t *testing.T) {
	app := newApplicationDir(t, "amazon.invalid")

	if err := NewProject(NewProjectOptions{ParentDir: app}); err == nil {
		t.Fatal("New accepted an application directory whose base name is not a valid project name")
	}
	if _, err := os.Stat(filepath.Join(app, "qunerve")); err == nil {
		t.Error("New left a partial Qunerve child behind after refusing")
	}
}

func TestNewRefusesAnExistingProject(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	if err := NewProject(NewProjectOptions{ParentDir: app}); err != nil {
		t.Fatalf("New (first): %v", err)
	}

	if err := NewProject(NewProjectOptions{ParentDir: app}); err == nil {
		t.Fatal("New ran again against an already-populated Qunerve directory")
	}
}

func TestAuthNewThenNewComposeIntoTheSameLayout(t *testing.T) {
	app := newApplicationDir(t, "amazon")

	if err := NewAuth(NewAuthOptions{ParentDir: app}); err != nil {
		t.Fatalf("NewAuth: %v", err)
	}
	root := filepath.Join(app, "qunerve")
	if _, err := os.Stat(filepath.Join(root, "project")); err == nil {
		t.Fatal("NewAuth created project/ before New ran")
	}

	authSnapshot := mustSnapshot(t, filepath.Join(root, "auth"))

	if err := NewProject(NewProjectOptions{ParentDir: app}); err != nil {
		t.Fatalf("New: %v", err)
	}

	if got := mustSnapshot(t, filepath.Join(root, "auth")); got != authSnapshot {
		t.Error("New modified the auth/ directory it composed with")
	}

	body, err := os.ReadFile(filepath.Join(root, "project", "qunerve.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "auth: required") {
		t.Errorf("qunerve.yaml does not declare auth: required:\n%s", body)
	}
	authYAML, err := os.ReadFile(filepath.Join(root, "project", "auth.yaml"))
	if err != nil {
		t.Fatalf("read project/auth.yaml: %v", err)
	}
	if !strings.Contains(string(authYAML), "../auth/bundle") {
		t.Errorf("auth.yaml root is not the expected relative path:\n%s", authYAML)
	}
}

func TestNewThenAuthNewComposeIntoTheSameLayout(t *testing.T) {
	app := newApplicationDir(t, "amazon")

	if err := NewProject(NewProjectOptions{ParentDir: app}); err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := NewAuth(NewAuthOptions{ParentDir: app}); err != nil {
		t.Fatalf("NewAuth: %v", err)
	}

	root := filepath.Join(app, "qunerve")
	body, err := os.ReadFile(filepath.Join(root, "project", "qunerve.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "auth: required") {
		t.Errorf("qunerve.yaml does not declare auth: required after auth new:\n%s", body)
	}
	if _, err := os.Stat(filepath.Join(root, "project", "auth.yaml")); err != nil {
		t.Errorf("expected project/auth.yaml to exist: %v", err)
	}
}

// A process can stop after publishing local auth/ but before it writes the
// project's binding. A retry must finish that exact state, while ordinary
// already-configured projects remain protected from accidental rebinding.
func TestNewAuthResumesAnIssuedLocalAuthWithAnUnconfiguredProject(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	if err := NewProject(NewProjectOptions{ParentDir: app}); err != nil {
		t.Fatalf("New: %v", err)
	}

	root := filepath.Join(app, "qunerve")
	if err := workspace.Create(workspace.CreateOptions{
		Name:   "amazon-auth",
		Root:   filepath.Join(root, "auth"),
		Policy: workspace.DefaultPolicy(),
	}); err != nil {
		t.Fatalf("create local auth for interrupted-state fixture: %v", err)
	}

	if err := NewAuth(NewAuthOptions{ParentDir: app}); err != nil {
		t.Fatalf("NewAuth did not resume local composition: %v", err)
	}
	if _, err := project.Load(filepath.Join(root, "project"), project.BrokerScope(), time.Now()); err != nil {
		t.Fatalf("project did not resolve after NewAuth resumed composition: %v", err)
	}
}

func TestInitializeAuthCreatesOnlyLocalAuth(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	root := filepath.Join(app, "qunerve")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := InitializeAuth(InitializeAuthOptions{RootDir: root}); err != nil {
		t.Fatalf("InitializeAuth: %v", err)
	}
	if _, err := workspace.Open(filepath.Join(root, "auth")); err != nil {
		t.Fatalf("open generated auth: %v", err)
	}
	for _, path := range []string{filepath.Join(root, ".gitignore"), filepath.Join(root, ".qunerve")} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("InitializeAuth did not create %s: %v", path, err)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "project")); err == nil {
		t.Error("InitializeAuth created project/")
	}
}

func TestInitializeAuthAndInitializeComposeInEitherOrder(t *testing.T) {
	t.Run("project then auth", func(t *testing.T) {
		app := newApplicationDir(t, "amazon")
		root := filepath.Join(app, "qunerve")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := InitializeProject(InitializeProjectOptions{RootDir: root}); err != nil {
			t.Fatalf("Initialize: %v", err)
		}
		if err := InitializeAuth(InitializeAuthOptions{RootDir: root}); err != nil {
			t.Fatalf("InitializeAuth: %v", err)
		}
		if _, err := project.Load(filepath.Join(root, "project"), project.BrokerScope(), time.Now()); err != nil {
			t.Fatalf("project did not resolve after auth init: %v", err)
		}
	})

	t.Run("auth then project", func(t *testing.T) {
		app := newApplicationDir(t, "amazon")
		root := filepath.Join(app, "qunerve")
		if err := os.Mkdir(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := InitializeAuth(InitializeAuthOptions{RootDir: root}); err != nil {
			t.Fatalf("InitializeAuth: %v", err)
		}
		authSnapshot := mustSnapshot(t, filepath.Join(root, "auth"))
		if err := InitializeProject(InitializeProjectOptions{RootDir: root}); err != nil {
			t.Fatalf("Initialize: %v", err)
		}
		if got := mustSnapshot(t, filepath.Join(root, "auth")); got != authSnapshot {
			t.Error("Initialize modified auth/ while composing with it")
		}
		if _, err := project.Load(filepath.Join(root, "project"), project.BrokerScope(), time.Now()); err != nil {
			t.Fatalf("project did not resolve after init: %v", err)
		}
	})
}

func TestInitializeAuthRefusesMalformedProjectBeforeIssuingAuth(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	root := filepath.Join(app, "qunerve")
	if err := os.MkdirAll(filepath.Join(root, "project"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := InitializeAuth(InitializeAuthOptions{RootDir: root}); err == nil {
		t.Fatal("InitializeAuth accepted a malformed project/")
	}
	if _, err := os.Stat(filepath.Join(root, "auth")); err == nil {
		t.Error("InitializeAuth issued auth despite refusing the malformed project")
	}
}

func TestInitializeAuthRefusesAConfiguredProjectBeforeIssuingAuth(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	root := filepath.Join(app, "qunerve")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := InitializeProject(InitializeProjectOptions{RootDir: root}); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	externalAuth := filepath.Join(t.TempDir(), "external-auth")
	if err := workspace.Create(workspace.CreateOptions{
		Name: "external-auth", Root: externalAuth, Policy: workspace.DefaultPolicy(),
	}); err != nil {
		t.Fatalf("create external auth: %v", err)
	}
	projectDir := filepath.Join(root, "project")
	if err := project.ConfigureAuth(project.ConfigureAuthOptions{
		ProjectDir: projectDir, AuthArg: externalAuth, InvocationDir: projectDir,
	}); err != nil {
		t.Fatalf("configure external auth: %v", err)
	}

	if err := InitializeAuth(InitializeAuthOptions{RootDir: root}); err == nil {
		t.Fatal("InitializeAuth accepted a project already configured with auth")
	}
	if _, err := os.Stat(filepath.Join(root, "auth")); err == nil {
		t.Error("InitializeAuth created local auth despite refusing the configured project")
	}
}

func TestNewAuthDomainNameIsOrderIndependent(t *testing.T) {
	appBefore := newApplicationDir(t, "amazon")
	if err := NewAuth(NewAuthOptions{ParentDir: appBefore}); err != nil {
		t.Fatalf("NewAuth (before new): %v", err)
	}
	beforeConfig, err := os.ReadFile(filepath.Join(appBefore, "qunerve", "auth", "authority.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	appAfter := newApplicationDir(t, "amazon")
	if err := NewProject(NewProjectOptions{ParentDir: appAfter}); err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := NewAuth(NewAuthOptions{ParentDir: appAfter}); err != nil {
		t.Fatalf("NewAuth (after new): %v", err)
	}
	afterConfig, err := os.ReadFile(filepath.Join(appAfter, "qunerve", "auth", "authority.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(beforeConfig), "name: amazon-auth") {
		t.Errorf("domain name not derived from parent when auth new runs first:\n%s", beforeConfig)
	}
	if !strings.Contains(string(afterConfig), "name: amazon-auth") {
		t.Errorf("domain name not derived from parent when auth new runs second:\n%s", afterConfig)
	}
}

// validConfigOnlyBody is a minimal, valid administrator-prepared
// auth/authority.yaml declaration — the state NewAuth generates from rather
// than defaulting.
const validConfigOnlyBody = "version: 1\nname: custom-auth\nmode: local\n" +
	"tls:\n  broker:\n    client_auth_required: false\n  peering:\n    identities_enabled: true\n" +
	"broker:\n  certificate_sans:\n    - localhost\n    - 127.0.0.1\n"

func TestNewAuthGeneratesFromAnExistingConfigOnlyDeclaration(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	root := filepath.Join(app, "qunerve")
	authDir := filepath.Join(root, "auth")
	if err := os.MkdirAll(authDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(authDir, "authority.yaml"), []byte(validConfigOnlyBody), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := NewAuth(NewAuthOptions{ParentDir: app}); err != nil {
		t.Fatalf("NewAuth: %v", err)
	}

	config, err := os.ReadFile(filepath.Join(authDir, "authority.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// The declared name, not the "<project>-auth" default, must control
	// the generated domain — that is the entire point of preparing a
	// config-only declaration first.
	if !strings.Contains(string(config), "name: custom-auth") {
		t.Errorf("NewAuth did not preserve the administrator-prepared declaration: %s", config)
	}
	for _, path := range []string{
		filepath.Join(authDir, "authority", "ca.pem"),
		filepath.Join(authDir, "bundle", "bundle.yaml"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("expected %s to exist after generating from the declaration: %v", path, err)
		}
	}
}

func TestNewAuthRefusesAPartiallyGeneratedConfigOnlyDeclaration(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	root := filepath.Join(app, "qunerve")
	authDir := filepath.Join(root, "auth")
	if err := os.MkdirAll(authDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(authDir, "authority.yaml"), []byte(validConfigOnlyBody), 0o644); err != nil {
		t.Fatal(err)
	}
	// Simulate an interruption between the two subtree publications: only
	// authority/ exists, matching declare.go's own documented failure
	// window.
	if err := os.Mkdir(filepath.Join(authDir, "authority"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := NewAuth(NewAuthOptions{ParentDir: app}); err == nil {
		t.Fatal("NewAuth silently resumed a partially generated config-only declaration")
	}
	if _, err := os.Stat(filepath.Join(authDir, "bundle")); err == nil {
		t.Error("NewAuth generated bundle/ against a refused state")
	}
}

func TestNewAuthRefusesAnAlreadyIssuedAuth(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	if err := NewAuth(NewAuthOptions{ParentDir: app}); err != nil {
		t.Fatalf("NewAuth (first): %v", err)
	}

	if err := NewAuth(NewAuthOptions{ParentDir: app}); err == nil {
		t.Fatal("NewAuth ran again against an already-generated auth/")
	}
}

func TestInitializeRefusesTheApplicationRootItself(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	if err := os.MkdirAll(filepath.Join(app, "services", "catalog"), 0o755); err != nil {
		t.Fatal(err)
	}

	if err := InitializeProject(InitializeProjectOptions{RootDir: app}); err == nil {
		t.Fatal("Initialize accepted the application root itself, alongside services/")
	}
	if _, err := os.Stat(filepath.Join(app, "project")); err == nil {
		t.Error("Initialize created project/ despite refusing")
	}
}

func TestInitializeDerivesTheProjectNameFromTheParentDirectory(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	root := filepath.Join(app, "qunerve")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}

	if err := InitializeProject(InitializeProjectOptions{RootDir: root}); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	body, err := os.ReadFile(filepath.Join(root, "project", "qunerve.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "name: amazon") {
		t.Errorf("project name was not derived from the grandparent application directory: %s", body)
	}
	if _, err := os.Stat(filepath.Join(root, ".gitignore")); err != nil {
		t.Errorf("expected root .gitignore to exist: %v", err)
	}
}

func TestInitializePreservesAnExistingGitIgnore(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	root := filepath.Join(app, "qunerve")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	existing := "# already here\ncustom-entry\n"
	if err := os.WriteFile(filepath.Join(root, ".gitignore"), []byte(existing), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := InitializeProject(InitializeProjectOptions{RootDir: root}); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	body, err := os.ReadFile(filepath.Join(root, ".gitignore"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(body)
	if !strings.Contains(got, "custom-entry") {
		t.Errorf(".gitignore lost its existing content:\n%s", got)
	}
	if !strings.Contains(got, "/auth/") || !strings.Contains(got, "/.qunerve/") {
		t.Errorf(".gitignore is missing the expected entries:\n%s", got)
	}
}

// TestInitializeRefusesAWrongTypedQunerveDirBeforeAnyWrite is the
// regression for a wrong-typed root .qunerve (a plain file standing in for
// the directory): Initialize must refuse before publishing project/ or
// touching .gitignore, not discover the problem afterward and leave a
// partial transition behind.
func TestInitializeRefusesAWrongTypedQunerveDirBeforeAnyWrite(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	root := filepath.Join(app, "qunerve")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".qunerve"), []byte("not a directory"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := InitializeProject(InitializeProjectOptions{RootDir: root}); err == nil {
		t.Fatal("Initialize accepted a wrong-typed .qunerve entry")
	}
	if _, err := os.Stat(filepath.Join(root, "project")); err == nil {
		t.Error("Initialize published project/ despite refusing on a wrong-typed .qunerve")
	}
	if _, err := os.Stat(filepath.Join(root, ".gitignore")); err == nil {
		t.Error("Initialize created .gitignore despite refusing on a wrong-typed .qunerve")
	}
}

// TestNewConcurrentFirstCreationPublishesExactlyOneRoot is the
// interruption/concurrency case internal/infra/fstx exists to make safe: two
// callers racing qunerve new against the same absent root must not corrupt
// each other's work. Exactly one publishes root; the other observes it
// afterward through the ordinary existing-root refusal path, since a plain
// project (auth: none) is not a state New composes with.
func TestNewConcurrentFirstCreationPublishesExactlyOneRoot(t *testing.T) {
	app := newApplicationDir(t, "amazon")

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs[i] = NewProject(NewProjectOptions{ParentDir: app})
		}(i)
	}
	wg.Wait()

	successes := 0
	for _, err := range errs {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("got %d successful concurrent New calls, want exactly 1 (errors: %v)", successes, errs)
	}

	root := filepath.Join(app, "qunerve")
	body, err := os.ReadFile(filepath.Join(root, "project", "qunerve.yaml"))
	if err != nil {
		t.Fatalf("read published qunerve.yaml: %v", err)
	}
	if !strings.Contains(string(body), "name: amazon") {
		t.Errorf("published project was not for amazon: %s", body)
	}

	matches, err := filepath.Glob(filepath.Join(app, ".qunerve.staging-*"))
	if err != nil {
		t.Fatalf("glob staging leftovers: %v", err)
	}
	if len(matches) != 0 {
		t.Errorf("concurrent creation left staging directories behind: %v", matches)
	}
}

// TestNewRefusesASymlinkedTarget proves the transaction primitive's
// symlink refusal is reachable through the public New entry point, not
// only internal/infra/fstx's own unit tests.
func TestNewRefusesASymlinkedTarget(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	elsewhere := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.Mkdir(elsewhere, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(app, "qunerve")); err != nil {
		t.Fatal(err)
	}

	if err := NewProject(NewProjectOptions{ParentDir: app}); err == nil {
		t.Fatal("New accepted a symlinked target directory")
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "project")); err == nil {
		t.Error("New followed the symlink and wrote into the directory it points to")
	}
}

func mustSnapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		b.WriteString(rel)
		b.WriteString(":")
		if !info.IsDir() {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			b.Write(data)
		}
		b.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", dir, err)
	}
	return b.String()
}
