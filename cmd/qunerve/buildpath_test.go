package main

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// buildQunerve compiles the qunerve binary into a fresh temp directory
// with the given extra build flags (e.g. "-ldflags", "..."), returning
// its path. It builds by full import path rather than a CWD-relative
// one, so it resolves correctly regardless of the test binary's own
// working directory, as long as that directory is inside this module —
// which it always is, under `go test`.
func buildQunerve(t *testing.T, extraArgs ...string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "qunerve")
	args := append([]string{"build", "-o", out}, extraArgs...)
	args = append(args, "github.com/qunerve/qunerve/cmd/qunerve")
	cmd := exec.Command("go", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %v: %v\n%s", args, err, output)
	}
	return out
}

func runBinary(t *testing.T, path string, args ...string) string {
	t.Helper()
	cmd := exec.Command(path, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", path, args, err, out)
	}
	return string(out)
}

// TestMakeStyleLdflagsBinaryReportsRepositoryMetadata builds with exactly
// the ldflags formula the Makefile itself computes (git describe, git
// rev-parse --short), then asserts the built binary reports those exact
// values — proving a real Make-style build actually produces
// repository-derived identity, not merely that the resolver's pure
// branches individually behave as expected.
func TestMakeStyleLdflagsBinaryReportsRepositoryMetadata(t *testing.T) {
	gitVersion, err := exec.Command("git", "describe", "--tags", "--always", "--dirty").Output()
	if err != nil {
		t.Skip("git describe unavailable in this environment; cannot exercise the Make build path")
	}
	gitCommit, err := exec.Command("git", "rev-parse", "--short", "HEAD").Output()
	if err != nil {
		t.Skip("git rev-parse unavailable in this environment; cannot exercise the Make build path")
	}
	v := strings.TrimSpace(string(gitVersion))
	c := strings.TrimSpace(string(gitCommit))

	bin := buildQunerve(t, "-ldflags", fmt.Sprintf("-X main.version=%s -X main.commit=%s", v, c))
	out := runBinary(t, bin, "version")

	// Suppressing a duplicate ", modified" marker when the Makefile's own
	// -dirty suffix already shows it means the expected output is the
	// same shape whether or not v ends in -dirty.
	want := fmt.Sprintf("qunerve %s (commit %s)\n", v, c)
	if out != want {
		t.Fatalf("version output = %q, want %q", out, want)
	}
}

// TestPlainGoBuiltBinaryNeverPrintsCommitNone builds with no -ldflags at
// all — the `go build`/`go install` path the linker injection points
// never receive — and proves the binary still identifies itself
// (starting with "qunerve ") without ever printing the literal
// placeholder "none".
func TestPlainGoBuiltBinaryNeverPrintsCommitNone(t *testing.T) {
	bin := buildQunerve(t)
	out := runBinary(t, bin, "version")
	if strings.Contains(out, "none") {
		t.Fatalf("version output = %q, want it to never contain the literal placeholder \"none\"", out)
	}
	if !strings.HasPrefix(out, "qunerve ") {
		t.Fatalf("version output = %q, want it to start with \"qunerve \"", out)
	}
}

// TestExplicitLinkerValuesWinOverEmbeddedFallback builds with synthetic
// linker values and -buildvcs=false — so no embedded VCS build
// information is present to blend in at all (deterministic regardless of
// whether this checkout itself happens to be dirty when the test runs) —
// and proves the linker-injected version and commit are exactly what the
// binary reports.
func TestExplicitLinkerValuesWinOverEmbeddedFallback(t *testing.T) {
	bin := buildQunerve(t, "-buildvcs=false", "-ldflags", "-X main.version=v9.9.9-test -X main.commit=deadbeefcafe0000000000000000000000000000")
	out := runBinary(t, bin, "version")
	want := "qunerve v9.9.9-test (commit deadbeefcafe0000000000000000000000000000)\n"
	if out != want {
		t.Fatalf("version output = %q, want %q (explicit linker values must win over embedded VCS fallback)", out, want)
	}
}

// TestBuiltBinaryVersionAndDoubleDashVersionAreByteIdentical is the
// build-path counterpart to help_test.go's in-process check: a real
// compiled binary, not just run() called directly, must still print
// exactly the same thing for "version" and "--version".
func TestBuiltBinaryVersionAndDoubleDashVersionAreByteIdentical(t *testing.T) {
	bin := buildQunerve(t)
	viaVersion := runBinary(t, bin, "version")
	viaFlag := runBinary(t, bin, "--version")
	if viaVersion != viaFlag {
		t.Fatalf("%s version = %q, %s --version = %q, want byte-identical", bin, viaVersion, bin, viaFlag)
	}
}

// TestBuiltBinaryHelpFormsExitZero is a build-path smoke test for the
// root help aliases: a real compiled binary, invoked as a real
// subprocess (exercising os.Args and process exit status, not just
// run()'s in-process return value), must exit successfully for each one.
func TestBuiltBinaryHelpFormsExitZero(t *testing.T) {
	bin := buildQunerve(t)
	for _, args := range [][]string{nil, {"-h"}, {"--help"}, {"help"}} {
		out := runBinary(t, bin, args...)
		if !strings.Contains(out, "Usage:") {
			t.Fatalf("%s %v output = %q, want root help", bin, args, out)
		}
	}
}
