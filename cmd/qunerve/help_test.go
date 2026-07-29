package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

// runCapture runs run(args, ...) against a fresh buffer and returns what
// was written to it, alongside the error run returned.
func runCapture(t *testing.T, args []string) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	err := run(args, &buf)
	return buf.String(), err
}

// TestRootHelpFormsAreByteIdentical proves qunerve, qunerve -h, qunerve
// --help, and qunerve help all print exactly the same root help and exit
// successfully — not merely that each one individually succeeds.
func TestRootHelpFormsAreByteIdentical(t *testing.T) {
	forms := map[string][]string{
		"no args": nil,
		"-h":      {"-h"},
		"--help":  {"--help"},
		"help":    {"help"},
	}
	var want string
	first := true
	for name, args := range forms {
		out, err := runCapture(t, args)
		if err != nil {
			t.Fatalf("run(%v) = %v, want success", args, err)
		}
		if out == "" {
			t.Fatalf("run(%v) wrote nothing", args)
		}
		if first {
			want = out
			first = false
			continue
		}
		if out != want {
			t.Errorf("run(%v) [%s] output differs from the first form's output", args, name)
		}
	}
}

// TestRootHelpListsEveryFamilyExactlyOnce guards against root help
// silently drifting out of sync with the real dispatch table — every
// currently implemented family must be named, and none may appear twice.
func TestRootHelpListsEveryFamilyExactlyOnce(t *testing.T) {
	out, err := runCapture(t, nil)
	if err != nil {
		t.Fatalf("run(nil) = %v, want success", err)
	}
	for _, family := range []string{"new", "init", "auth", "sidecar", "broker", "ctl", "status", "version"} {
		n := strings.Count(out, "\n  "+family)
		if n != 1 {
			t.Errorf("root help mentions %q as a command %d times, want exactly 1:\n%s", family, n, out)
		}
	}
}

// dispatchLevels is every command path the CLI currently offers scoped
// help for, split on spaces into a command path.
var dispatchLevels = []string{
	"new",
	"init",
	"auth",
	"auth new",
	"auth init",
	"auth config",
	"auth badge",
	"auth badge new",
	"auth badge reissue",
	"auth cert",
	"auth cert reissue",
	"auth status",
	"sidecar",
	"sidecar new",
	"sidecar validate",
	"sidecar start",
	"sidecar ps",
	"sidecar list",
	"sidecar logs",
	"sidecar restart",
	"sidecar stop",
	"sidecar rm",
	"broker",
	"broker config",
	"broker config show",
	"broker config validate",
	"broker start",
	"broker status",
	"broker logs",
	"broker restart",
	"broker stop",
	"ctl",
	"ctl validate",
	"ctl status",
	"status",
	"version",
}

// TestScopedHelpFormsAreByteIdenticalForEveryDispatchLevel proves, for
// every dispatch level, that "qunerve help <path>", "qunerve <path>
// --help", and "qunerve <path> -h" all print exactly the same scoped
// help and exit successfully.
func TestScopedHelpFormsAreByteIdenticalForEveryDispatchLevel(t *testing.T) {
	for _, level := range dispatchLevels {
		t.Run(level, func(t *testing.T) {
			words := strings.Fields(level)

			helpArgs := append([]string{"help"}, words...)
			viaHelp, err := runCapture(t, helpArgs)
			if err != nil {
				t.Fatalf("run(%v) = %v, want success", helpArgs, err)
			}
			if viaHelp == "" {
				t.Fatalf("run(%v) wrote no help text", helpArgs)
			}

			longArgs := append(append([]string{}, words...), "--help")
			viaLong, err := runCapture(t, longArgs)
			if err != nil {
				t.Fatalf("run(%v) = %v, want success", longArgs, err)
			}
			if viaLong != viaHelp {
				t.Errorf("run(%v) output differs from run(%v):\n--- help ---\n%s\n--- --help ---\n%s",
					longArgs, helpArgs, viaHelp, viaLong)
			}

			shortArgs := append(append([]string{}, words...), "-h")
			viaShort, err := runCapture(t, shortArgs)
			if err != nil {
				t.Fatalf("run(%v) = %v, want success", shortArgs, err)
			}
			if viaShort != viaHelp {
				t.Errorf("run(%v) output differs from run(%v):\n--- help ---\n%s\n--- -h ---\n%s",
					shortArgs, helpArgs, viaHelp, viaShort)
			}
		})
	}
}

// TestScopedHelpNeverWritesTheGenericRootHelp is a sharper non-vacuity
// check than "output is non-empty": every scoped dispatch level's help
// must actually be its own text, not an accidental fallthrough to the
// root help text (which would still be non-empty and would still pass a
// weaker check).
func TestScopedHelpNeverWritesTheGenericRootHelp(t *testing.T) {
	rootOut, err := runCapture(t, nil)
	if err != nil {
		t.Fatalf("run(nil) = %v, want success", err)
	}
	for _, level := range dispatchLevels {
		if level == "" {
			continue
		}
		t.Run(level, func(t *testing.T) {
			words := strings.Fields(level)
			out, err := runCapture(t, append([]string{"help"}, words...))
			if err != nil {
				t.Fatalf("run() = %v, want success", err)
			}
			if out == rootOut {
				t.Errorf("scoped help for %q is byte-identical to root help; it likely fell through instead of matching", level)
			}
		})
	}
}

// TestCtlHelpAcceptsBothSyntaxAndRealInvocationForms is the dedicated
// regression for ctl's dual-path help handling: the syntax-oriented form
// after "qunerve help ctl ..." and the real invocation with an actual
// operator name in front of the action must resolve to byte-identical
// scoped help, and the operator name itself must never be validated or
// resolved (no project, no OperatorScope lookup) merely to answer a help
// request.
func TestCtlHelpAcceptsBothSyntaxAndRealInvocationForms(t *testing.T) {
	for _, action := range []string{"validate", "status"} {
		t.Run(action, func(t *testing.T) {
			syntax, err := runCapture(t, []string{"help", "ctl", action})
			if err != nil {
				t.Fatalf("run(help ctl %s) = %v, want success", action, err)
			}

			real, err := runCapture(t, []string{"ctl", "some-operator-name-that-does-not-exist", action, "--help"})
			if err != nil {
				t.Fatalf("run(ctl <name> %s --help) = %v, want success even though the operator does not exist", action, err)
			}
			if real != syntax {
				t.Errorf("real-invocation ctl help differs from syntax-oriented ctl help:\n--- syntax ---\n%s\n--- real ---\n%s", syntax, real)
			}
		})
	}
}

// TestCtlBareHelpFallsBackToTopLevel proves an operator name given with
// no action yet resolves to ctl's own top-level help rather than an
// error — help is never blocked on an incomplete invocation.
func TestCtlBareHelpFallsBackToTopLevel(t *testing.T) {
	top, err := runCapture(t, []string{"help", "ctl"})
	if err != nil {
		t.Fatalf("run(help ctl) = %v, want success", err)
	}
	withName, err := runCapture(t, []string{"ctl", "some-operator", "--help"})
	if err != nil {
		t.Fatalf("run(ctl <name> --help) = %v, want success", err)
	}
	if withName != top {
		t.Errorf("run(ctl <name> --help) = %q, want it to match ctl's own top-level help %q", withName, top)
	}
}

// TestVersionAndDoubleDashVersionAreByteIdentical is the version half of
// the byte-identical acceptance criterion.
func TestVersionAndDoubleDashVersionAreByteIdentical(t *testing.T) {
	viaVersion, err := runCapture(t, []string{"version"})
	if err != nil {
		t.Fatalf("run(version) = %v, want success", err)
	}
	viaFlag, err := runCapture(t, []string{"--version"})
	if err != nil {
		t.Fatalf("run(--version) = %v, want success", err)
	}
	if viaVersion != viaFlag {
		t.Errorf("run(version) = %q, run(--version) = %q, want byte-identical", viaVersion, viaFlag)
	}
}

// TestVersionHelpIsDistinctFromVersionOutput proves "qunerve version -h"
// and "qunerve help version" print the version command's own scoped help
// (purpose and usage forms) — not the resolved build identity "qunerve
// version" itself prints.
func TestVersionHelpIsDistinctFromVersionOutput(t *testing.T) {
	identity, err := runCapture(t, []string{"version"})
	if err != nil {
		t.Fatalf("run(version) = %v, want success", err)
	}
	help, err := runCapture(t, []string{"version", "-h"})
	if err != nil {
		t.Fatalf("run(version -h) = %v, want success", err)
	}
	if help == identity {
		t.Fatalf("run(version -h) = %q, want version's own scoped help, not the resolved build identity", help)
	}
	viaHelpCmd, err := runCapture(t, []string{"help", "version"})
	if err != nil {
		t.Fatalf("run(help version) = %v, want success", err)
	}
	if viaHelpCmd != help {
		t.Errorf("run(help version) = %q, want it to match run(version -h) = %q", viaHelpCmd, help)
	}
}

// TestUnknownTopLevelCommandPointsToRootHelp proves an unrecognized first
// argument is an error, writes to stderr territory (i.e. is returned as
// an error, not written to the stdout writer), and names the root help
// hint.
func TestUnknownTopLevelCommandPointsToRootHelp(t *testing.T) {
	out, err := runCapture(t, []string{"bogus"})
	if err == nil {
		t.Fatal("run([bogus]) = nil, want an error")
	}
	if out != "" {
		t.Errorf("run([bogus]) wrote %q to stdout, want nothing", out)
	}
	if !strings.Contains(err.Error(), "Run 'qunerve --help' for usage.") {
		t.Errorf("run([bogus]) error = %v, want it to point to 'qunerve --help'", err)
	}
}

// TestRemovedCommandsAreRejectedAsUnknown proves the pre-rename `security`
// family and the removed `deployment` family are rejected as unknown
// top-level commands rather than acting as aliases for their replacements.
func TestRemovedCommandsAreRejectedAsUnknown(t *testing.T) {
	for _, family := range []string{"security", "deployment"} {
		t.Run(family, func(t *testing.T) {
			_, err := runCapture(t, []string{family})
			if err == nil {
				t.Fatalf("run([%s]) succeeded, want it rejected as unknown", family)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("unknown subcommand %q", family)) {
				t.Errorf("run([%s]) error = %v, want it named as unknown", family, err)
			}
		})
	}
}

// TestUnknownNestedCommandPointsToNearestValidParent spot-checks the
// nearest-valid-parent hint at a few different nesting depths across
// different families — one level deep (security bogus), two levels deep
// (security badge bogus, broker config bogus), and the name-first ctl
// family's own action word.
func TestUnknownNestedCommandPointsToNearestValidParent(t *testing.T) {
	tests := []struct {
		args []string
		hint string
	}{
		{[]string{"auth", "bogus"}, "Run 'qunerve help auth' for usage."},
		{[]string{"auth", "badge", "bogus"}, "Run 'qunerve help auth badge' for usage."},
		{[]string{"auth", "cert", "bogus"}, "Run 'qunerve help auth cert' for usage."},
		{[]string{"sidecar", "bogus"}, "Run 'qunerve help sidecar' for usage."},
		{[]string{"broker", "bogus"}, "Run 'qunerve help broker' for usage."},
		{[]string{"broker", "config", "bogus"}, "Run 'qunerve help broker config' for usage."},
		{[]string{"ctl", "some-operator", "bogus"}, "Run 'qunerve help ctl' for usage."},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			out, err := runCapture(t, tt.args)
			if err == nil {
				t.Fatalf("run(%v) = nil, want an error", tt.args)
			}
			if out != "" {
				t.Errorf("run(%v) wrote %q to stdout, want nothing", tt.args, out)
			}
			if !strings.Contains(err.Error(), tt.hint) {
				t.Errorf("run(%v) error = %v, want it to contain %q", tt.args, err, tt.hint)
			}
		})
	}
}

// TestInvalidHelpPathPointsToNearestValidParent proves "qunerve help
// <invalid-path>" is itself an error — not a silently empty or
// best-effort help body — following the same nearest-valid-parent rule
// as an invalid operational command.
func TestInvalidHelpPathPointsToNearestValidParent(t *testing.T) {
	tests := []struct {
		args []string
		hint string
	}{
		{[]string{"help", "bogus"}, "Run 'qunerve --help' for usage."},
		{[]string{"help", "auth", "bogus"}, "Run 'qunerve help auth' for usage."},
		{[]string{"help", "auth", "badge", "bogus"}, "Run 'qunerve help auth badge' for usage."},
		{[]string{"help", "broker", "config", "bogus"}, "Run 'qunerve help broker config' for usage."},
	}
	for _, tt := range tests {
		t.Run(strings.Join(tt.args, " "), func(t *testing.T) {
			out, err := runCapture(t, tt.args)
			if err == nil {
				t.Fatalf("run(%v) = nil, want an error", tt.args)
			}
			if out != "" {
				t.Errorf("run(%v) wrote %q to stdout, want no help body", tt.args, out)
			}
			if !strings.Contains(err.Error(), tt.hint) {
				t.Errorf("run(%v) error = %v, want it to contain %q", tt.args, err, tt.hint)
			}
		})
	}
}

// TestHelpTokenRecognizedAnywhereInInvocation proves -h/--help are found
// regardless of what other arguments (flags, positional leaf arguments)
// surround them, and are never mistaken for a flag's own value.
func TestHelpTokenRecognizedAnywhereInInvocation(t *testing.T) {
	want, err := runCapture(t, []string{"help", "sidecar", "logs"})
	if err != nil {
		t.Fatalf("run(help sidecar logs) = %v, want success", err)
	}
	got, err := runCapture(t, []string{"sidecar", "logs", "mypayment", "-f", "-h"})
	if err != nil {
		t.Fatalf("run(sidecar logs mypayment -f -h) = %v, want success", err)
	}
	if got != want {
		t.Errorf("run(sidecar logs mypayment -f -h) = %q, want it to match sidecar logs' own scoped help %q", got, want)
	}
}

// TestDoubleDashVersionIsOnlyRecognizedAsTheFirstArgument proves --version
// has no scoped, per-family form: it is not scanned for anywhere in the
// invocation the way -h/--help is.
func TestDoubleDashVersionIsOnlyRecognizedAsTheFirstArgument(t *testing.T) {
	out, err := runCapture(t, []string{"broker", "--version"})
	if err == nil {
		t.Fatalf("run(broker --version) = (%q, nil), want an error: --version is not a scoped broker flag", out)
	}
}
