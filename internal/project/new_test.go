package project

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/security/workspace"
)

func TestNewCreatesSecurityNoneProject(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "example")

	if err := New(NewOptions{Name: "example", Target: target, InvocationDir: parent}); err != nil {
		t.Fatalf("New: %v", err)
	}

	r, err := Load(target, BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !r.Insecure {
		t.Error("New with no --security produced a project that isn't security: none")
	}
	if _, statErr := os.Stat(filepath.Join(target, "security.yaml")); statErr == nil {
		t.Error("New with no --security wrote security.yaml")
	}
	for _, want := range []string{"qunerve.yaml", ".gitignore", "sidecars", filepath.Join("broker", "broker.conf")} {
		if _, statErr := os.Stat(filepath.Join(target, want)); statErr != nil {
			t.Errorf("missing %s: %v", want, statErr)
		}
	}
}

// TestNewSeedsBrokerConfLoopbackAndJetStreamDefaults proves deployment new
// writes the development defaults into broker/broker.conf, not the placeholder
// comment it used to: a fresh project must be loopback-ready
// and JetStream-enabled without an edit, since nothing in the CLI's own
// output tells an operator what to write there.
func TestNewSeedsBrokerConfLoopbackAndJetStreamDefaults(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "example")

	if err := New(NewOptions{Name: "example", Target: target, InvocationDir: parent}); err != nil {
		t.Fatalf("New: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(target, "broker", "broker.conf"))
	if err != nil {
		t.Fatalf("read broker.conf: %v", err)
	}
	want := "# Bind the generated development broker to loopback only.\n" +
		"host: 127.0.0.1\n" +
		"port: 4222\n" +
		"\n" +
		"# Keep this project's JetStream state in ignored local storage.\n" +
		"jetstream {\n" +
		"  store_dir: \".qunerve/broker/jetstream\"\n" +
		"}\n"
	if string(got) != want {
		t.Errorf("broker.conf = %q, want %q", got, want)
	}
}

func TestNewCreatesSecurityRequiredProjectThatStarts(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	parent := t.TempDir()
	target := filepath.Join(parent, "example")

	if err := New(NewOptions{
		Name: "example", Target: target, SecurityArg: domainRoot, InvocationDir: parent,
	}); err != nil {
		t.Fatalf("New: %v", err)
	}

	r, err := Load(target, BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if r.Insecure {
		t.Error("New with --security produced an Insecure project")
	}
}

// `deployment new example --security ./example-security` must produce a root that
// resolves from the project, not from wherever deployment new happened to
// be invoked.
func TestNewRelativeSecurityArgProducesRootThatResolvesFromProject(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy()) // .../<tmp>/example-security
	parent := filepath.Dir(domainRoot)
	target := filepath.Join(parent, "example")
	rel := "./" + filepath.Base(domainRoot)

	if err := New(NewOptions{
		Name: "example", Target: target, SecurityArg: rel, InvocationDir: parent,
	}); err != nil {
		t.Fatalf("New: %v", err)
	}

	binding := mustReadFile(t, filepath.Join(target, "security.yaml"))
	wantFragment := filepath.Join("..", filepath.Base(domainRoot), "deployment")
	if !strings.Contains(string(binding), wantFragment) {
		t.Errorf("security.yaml root does not contain %q:\n%s", wantFragment, binding)
	}

	elsewhere := t.TempDir()
	wd, _ := os.Getwd()
	if err := os.Chdir(elsewhere); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	if _, err := Load(target, BrokerScope(), time.Now()); err != nil {
		t.Fatalf("Load from an unrelated working directory: %v", err)
	}
}

func TestNewRefusesNonEmptyTarget(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "example")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "something"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	err := New(NewOptions{Name: "example", Target: target, InvocationDir: parent})
	if err == nil {
		t.Fatal("New wrote into a non-empty target directory")
	}
	// Refused up front by checkEmptyTarget, not merely as a side effect of
	// publishTarget's final os.Remove also refusing a non-empty directory —
	// the two would otherwise mask each other in this test.
	if !strings.Contains(err.Error(), "deployment new never writes into an existing populated directory") {
		t.Errorf("error does not come from the early empty-target check: %v", err)
	}
}

// Unlike security new, deployment new allows an already-existing, empty
// target because project creation owns an empty target directory.
func TestNewAllowsEmptyExistingTargetDirectory(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "example")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}

	if err := New(NewOptions{Name: "example", Target: target, InvocationDir: parent}); err != nil {
		t.Fatalf("New refused an empty pre-existing target: %v", err)
	}
}

func TestNewRefusesIncompleteDeploymentAndCreatesNothing(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "example")
	garbage := t.TempDir() // no deployment.yaml, no security.yaml

	err := New(NewOptions{Name: "example", Target: target, SecurityArg: garbage, InvocationDir: parent})
	if err == nil {
		t.Fatal("New accepted a --security path that is neither a domain nor a deployment root")
	}
	if _, statErr := os.Stat(target); statErr == nil {
		t.Error("New left a partial project behind after refusing an invalid --security")
	}
}

// New never writes into the domain it reads from: no badge is issued, no
// file under the domain changes.
func TestNewCreatesNoIdentitiesAndWritesNothingIntoTheDomain(t *testing.T) {
	domainRoot := newDomainOnly(t, workspace.DefaultPolicy())
	before := snapshotTree(t, domainRoot)

	parent := t.TempDir()
	target := filepath.Join(parent, "example")
	if err := New(NewOptions{
		Name: "example", Target: target, SecurityArg: domainRoot, InvocationDir: parent,
	}); err != nil {
		t.Fatalf("New: %v", err)
	}

	after := snapshotTree(t, domainRoot)
	if before != after {
		t.Error("New modified the security domain it read from")
	}
}

// snapshotTree hashes every regular file's path and content under root, so
// two snapshots can be compared for byte-for-byte equality without
// depending on modification times.
func snapshotTree(t *testing.T, root string) string {
	t.Helper()
	var paths []string
	if err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			paths = append(paths, path)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	sort.Strings(paths)

	h := sha256.New()
	for _, path := range paths {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(h, rel)
		f, err := os.Open(path)
		if err != nil {
			t.Fatalf("open %s: %v", path, err)
		}
		if _, err := io.Copy(h, f); err != nil {
			f.Close()
			t.Fatalf("read %s: %v", path, err)
		}
		f.Close()
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}
