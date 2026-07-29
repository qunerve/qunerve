package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// chdir changes the working directory to dir for the duration of the test.
func chdir(t *testing.T, dir string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })
}

// newApplicationDir creates a fresh application directory named base
// inside a temp dir.
func newApplicationDir(t *testing.T, base string) string {
	t.Helper()
	parent := t.TempDir()
	dir := filepath.Join(parent, base)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRunNewCreatesADefaultProject(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	chdir(t, app)

	if err := RunNew(nil); err != nil {
		t.Fatalf("RunNew: %v", err)
	}
	if _, err := os.Stat(filepath.Join(app, "qunerve", "project", "qunerve.yaml")); err != nil {
		t.Errorf("expected qunerve/project/qunerve.yaml to exist: %v", err)
	}
}

func TestRunNewRejectsPathsAndFlags(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"flag", []string{"--output", "x"}},
		{"two names", []string{"one", "two"}},
		{"path as name", []string{"a/b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			app := newApplicationDir(t, "amazon")
			chdir(t, app)
			if err := RunNew(tc.args); err == nil {
				t.Fatalf("RunNew(%v) succeeded, want a usage error", tc.args)
			}
		})
	}
}

func TestRunInitRejectsArgumentsAndFlags(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	root := filepath.Join(app, "qunerve")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	chdir(t, root)

	if err := RunInit([]string{"unexpected-name"}); err == nil {
		t.Fatal("RunInit accepted a positional argument")
	}
	if err := RunInit([]string{"--output", "elsewhere"}); err == nil {
		t.Fatal("RunInit accepted a flag")
	}
	if _, err := os.Stat(filepath.Join(root, "project")); err == nil {
		t.Error("RunInit created project/ despite rejecting its arguments")
	}
}

func TestRunInitCreatesAProjectFromTheCurrentDirectory(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	root := filepath.Join(app, "qunerve")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	chdir(t, root)

	if err := RunInit(nil); err != nil {
		t.Fatalf("RunInit: %v", err)
	}
	body, err := os.ReadFile(filepath.Join(root, "project", "qunerve.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "name: amazon") {
		t.Errorf("project name was not derived from the parent application directory: %s", body)
	}
}

func TestRunInitDirectlyFromTheApplicationRootRefuses(t *testing.T) {
	app := newApplicationDir(t, "amazon")
	if err := os.MkdirAll(filepath.Join(app, "services", "catalog"), 0o755); err != nil {
		t.Fatal(err)
	}
	chdir(t, app)

	if err := RunInit(nil); err == nil {
		t.Fatal("RunInit succeeded when run directly from the application root")
	}
	if _, err := os.Stat(filepath.Join(app, "project")); err == nil {
		t.Error("RunInit created project/ in the application root")
	}
	if _, err := os.Stat(filepath.Join(app, "services")); err != nil {
		t.Error("services/ should be untouched")
	}
}
