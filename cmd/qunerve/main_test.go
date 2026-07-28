package main

import (
	"strings"
	"testing"
)

func TestRunDispatch(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantErr string // empty means success
	}{
		{"no args", nil, "usage:"},
		{"unknown subcommand", []string{"bogus"}, "unknown subcommand"},
		{"version", []string{"version"}, ""},
		{"sidecar no args", []string{"sidecar"}, "usage:"},
		{"broker no args", []string{"broker"}, "usage:"},
		{"ctl no args", []string{"ctl"}, "usage:"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := run(tt.args)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("run(%v) = %v, want success", tt.args, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("run(%v) = %v, want error containing %q", tt.args, err, tt.wantErr)
			}
		})
	}
}
