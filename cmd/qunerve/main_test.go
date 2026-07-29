package main

import (
	"strings"
	"testing"
)

// TestRunDispatch exercises operational dispatch (not help — see
// help_test.go for the exhaustive help-path coverage): each family's own
// "no arguments" usage error, and that a real subcommand actually runs
// and writes real output rather than an error.
func TestRunDispatch(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantErr    string // empty means success
		wantStdout string // checked with Contains when non-empty
	}{
		{"unknown subcommand", []string{"bogus"}, "unknown subcommand", ""},
		{"deployment is removed", []string{"deployment"}, "unknown subcommand", ""},
		{"security is removed", []string{"security"}, "unknown subcommand", ""},
		{"version", []string{"version"}, "", "qunerve "},
		{"sidecar no args", []string{"sidecar"}, "usage:", ""},
		{"broker no args", []string{"broker"}, "usage:", ""},
		{"ctl no args", []string{"ctl"}, "usage:", ""},
		{"auth no args", []string{"auth"}, "usage:", ""},
		{"status too many args", []string{"status", "extra"}, "usage:", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := runCapture(t, tt.args)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("run(%v) = %v, want success", tt.args, err)
				}
			} else {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("run(%v) = %v, want error containing %q", tt.args, err, tt.wantErr)
				}
			}
			if tt.wantStdout != "" && !strings.Contains(out, tt.wantStdout) {
				t.Fatalf("run(%v) stdout = %q, want it to contain %q", tt.args, out, tt.wantStdout)
			}
		})
	}
}

// TestRunNoArgumentsPrintsRootHelpAndSucceeds proves bare `qunerve`
// prints root help and exits successfully, rather than a usage error.
func TestRunNoArgumentsPrintsRootHelpAndSucceeds(t *testing.T) {
	out, err := runCapture(t, nil)
	if err != nil {
		t.Fatalf("run(nil) = %v, want success", err)
	}
	if !strings.Contains(out, "Usage:") {
		t.Fatalf("run(nil) stdout = %q, want root help", out)
	}
}
