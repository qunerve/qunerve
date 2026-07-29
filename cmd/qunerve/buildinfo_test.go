package main

import (
	"bytes"
	"runtime/debug"
	"testing"
)

func buildInfoWith(mainVersion string, settings ...debug.BuildSetting) *debug.BuildInfo {
	return &debug.BuildInfo{
		Main:     debug.Module{Version: mainVersion},
		Settings: settings,
	}
}

func setting(key, value string) debug.BuildSetting {
	return debug.BuildSetting{Key: key, Value: value}
}

// TestResolveBuildMetadata covers every precedence branch resolveBuildMetadata
// implements, against a synthetic debug.BuildInfo — no real build, network
// access, or Git invocation is needed to exercise any of them.
func TestResolveBuildMetadata(t *testing.T) {
	tests := []struct {
		name          string
		linkerVersion string
		linkerCommit  string
		info          *debug.BuildInfo
		want          buildMetadata
	}{
		{
			name:          "complete release linker metadata wins outright",
			linkerVersion: "v1.2.3",
			linkerCommit:  "0123456789abcdef0123456789abcdef01234567",
			info:          nil,
			want: buildMetadata{
				Version: "v1.2.3", Commit: "0123456789abcdef0123456789abcdef01234567", Modified: false,
			},
		},
		{
			name:          "partial linker metadata falls back to build info for the missing half",
			linkerVersion: "v1.2.3", // linker version present
			linkerCommit:  "none",   // linker commit absent -> falls back
			info:          buildInfoWith("(devel)", setting("vcs.revision", "abc1234")),
			want:          buildMetadata{Version: "v1.2.3", Commit: "abc1234", Modified: false},
		},
		{
			name:          "installed semantic module version used when linker version is dev",
			linkerVersion: "dev",
			linkerCommit:  "none",
			info:          buildInfoWith("v0.9.1"),
			want:          buildMetadata{Version: "v0.9.1", Commit: "", Modified: false},
		},
		{
			name:          "(devel) module version is not release identity, falls back to dev",
			linkerVersion: "dev",
			linkerCommit:  "none",
			info:          buildInfoWith("(devel)"),
			want:          buildMetadata{Version: "dev", Commit: "", Modified: false},
		},
		{
			name:          "embedded vcs.revision supplies commit when linker commit is none",
			linkerVersion: "dev",
			linkerCommit:  "none",
			info:          buildInfoWith("(devel)", setting("vcs.revision", "deadbeef")),
			want:          buildMetadata{Version: "dev", Commit: "deadbeef", Modified: false},
		},
		{
			name:          "vcs.modified=true marks a plain go build as modified",
			linkerVersion: "dev",
			linkerCommit:  "none",
			info:          buildInfoWith("(devel)", setting("vcs.revision", "deadbeef"), setting("vcs.modified", "true")),
			want:          buildMetadata{Version: "dev", Commit: "deadbeef", Modified: true},
		},
		{
			name:          "vcs.modified=false leaves a clean checkout unmodified",
			linkerVersion: "dev",
			linkerCommit:  "none",
			info:          buildInfoWith("(devel)", setting("vcs.revision", "deadbeef"), setting("vcs.modified", "false")),
			want:          buildMetadata{Version: "dev", Commit: "deadbeef", Modified: false},
		},
		{
			name:          "a -dirty linker version is modified even without embedded vcs.modified",
			linkerVersion: "v1.2.3-3-gabc1234-dirty",
			linkerCommit:  "abc1234",
			info:          nil,
			want:          buildMetadata{Version: "v1.2.3-3-gabc1234-dirty", Commit: "abc1234", Modified: true},
		},
		{
			name:          "a -dirty linker version stays modified when vcs.modified also agrees",
			linkerVersion: "v1.2.3-3-gabc1234-dirty",
			linkerCommit:  "abc1234",
			info:          buildInfoWith("(devel)", setting("vcs.modified", "true")),
			want:          buildMetadata{Version: "v1.2.3-3-gabc1234-dirty", Commit: "abc1234", Modified: true},
		},
		{
			name:          "a +dirty module pseudo-version is modified too",
			linkerVersion: "dev",
			linkerCommit:  "none",
			info:          buildInfoWith("v0.0.0-20260101000000-abc1234+dirty"),
			want:          buildMetadata{Version: "v0.0.0-20260101000000-abc1234+dirty", Commit: "", Modified: true},
		},
		{
			name:          "missing build information still resolves from linker values alone",
			linkerVersion: "v1.2.3",
			linkerCommit:  "abc1234",
			info:          nil,
			want:          buildMetadata{Version: "v1.2.3", Commit: "abc1234", Modified: false},
		},
		{
			name:          "no linker metadata and no build information omits commit, stays dev",
			linkerVersion: "dev",
			linkerCommit:  "none",
			info:          nil,
			want:          buildMetadata{Version: "dev", Commit: "", Modified: false},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolveBuildMetadata(tt.linkerVersion, tt.linkerCommit, tt.info)
			if got != tt.want {
				t.Fatalf("resolveBuildMetadata(%q, %q, %+v) = %+v, want %+v",
					tt.linkerVersion, tt.linkerCommit, tt.info, got, tt.want)
			}
		})
	}
}

// TestRenderVersionNeverPrintsCommitNone proves an empty Commit omits the
// parenthesized clause entirely, rather than rendering "(commit )" or
// falling back to literally printing the placeholder "none".
func TestRenderVersionNeverPrintsCommitNone(t *testing.T) {
	var buf bytes.Buffer
	renderVersion(&buf, buildMetadata{Version: "dev", Commit: "", Modified: false})
	got := buf.String()
	if got != "qunerve dev\n" {
		t.Fatalf("renderVersion() = %q, want %q", got, "qunerve dev\n")
	}
}

// TestRenderVersionSuppressesDuplicateModifiedMarker proves a version
// that already carries a -dirty suffix does not also get a redundant
// ", modified" appended to the commit clause.
func TestRenderVersionSuppressesDuplicateModifiedMarker(t *testing.T) {
	var buf bytes.Buffer
	renderVersion(&buf, buildMetadata{Version: "v1.2.3-3-gabc1234-dirty", Commit: "abc1234", Modified: true})
	got := buf.String()
	want := "qunerve v1.2.3-3-gabc1234-dirty (commit abc1234)\n"
	if got != want {
		t.Fatalf("renderVersion() = %q, want %q (no duplicated modified marker)", got, want)
	}
}

// TestRenderVersionSuppressesDuplicateModifiedMarkerForPlusDirty is the
// same regression for Go's own pseudo-version dirty marker, "+dirty" —
// a different suffix than git describe's "-dirty" but the same
// duplication risk.
func TestRenderVersionSuppressesDuplicateModifiedMarkerForPlusDirty(t *testing.T) {
	var buf bytes.Buffer
	renderVersion(&buf, buildMetadata{Version: "v0.0.0-20260101000000-abc1234+dirty", Commit: "abc1234", Modified: true})
	got := buf.String()
	want := "qunerve v0.0.0-20260101000000-abc1234+dirty (commit abc1234)\n"
	if got != want {
		t.Fatalf("renderVersion() = %q, want %q (no duplicated modified marker)", got, want)
	}
}

// TestRenderVersionAppendsModifiedWhenVersionDoesNotShowIt is the other
// half: when Modified is true for a reason the version string itself does
// not already display (vcs.modified=true on a plain "dev" version), the
// marker must actually appear.
func TestRenderVersionAppendsModifiedWhenVersionDoesNotShowIt(t *testing.T) {
	var buf bytes.Buffer
	renderVersion(&buf, buildMetadata{Version: "dev", Commit: "0123456789abcdef", Modified: true})
	got := buf.String()
	want := "qunerve dev (commit 0123456789abcdef, modified)\n"
	if got != want {
		t.Fatalf("renderVersion() = %q, want %q", got, want)
	}
}

func TestRenderVersionOmitsModifiedWhenClean(t *testing.T) {
	var buf bytes.Buffer
	renderVersion(&buf, buildMetadata{Version: "v0.2.0", Commit: "0123456789abcdef", Modified: false})
	got := buf.String()
	want := "qunerve v0.2.0 (commit 0123456789abcdef)\n"
	if got != want {
		t.Fatalf("renderVersion() = %q, want %q", got, want)
	}
}

// TestCurrentBuildMetadataDoesNotPanic is a smoke test for the production
// wrapper: it must run against this test binary's own real build
// information (or its absence) without panicking, and must never resolve
// to a literal "none" commit.
func TestCurrentBuildMetadataDoesNotPanic(t *testing.T) {
	m := currentBuildMetadata()
	if m.Commit == "none" {
		t.Fatalf("currentBuildMetadata() = %+v, want Commit never literally \"none\"", m)
	}
	if m.Version == "" {
		t.Fatal("currentBuildMetadata() returned an empty Version")
	}
}
