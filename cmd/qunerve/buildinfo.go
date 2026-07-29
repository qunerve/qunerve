package main

import (
	"fmt"
	"io"
	"runtime/debug"
	"strings"
)

// buildMetadata is this executable's resolved build identity: a version,
// an optional commit, and whether the source tree that produced it had
// local modifications.
type buildMetadata struct {
	Version string
	// Commit is empty when no commit identity is known — never the
	// literal placeholder "none".
	Commit   string
	Modified bool
}

// dirtySuffixes are the two ways a resolved version can already show
// local modification in its own text: "-dirty", which `git describe
// --dirty` appends, and "+dirty", which Go's own toolchain appends to a
// synthesized pseudo-version. The resolver folds either into Modified;
// the renderer checks for either to avoid appending a second, redundant
// ", modified" marker next to a version that already shows it.
var dirtySuffixes = []string{"-dirty", "+dirty"}

// hasDirtySuffix reports whether v already displays local modification
// through one of dirtySuffixes.
func hasDirtySuffix(v string) bool {
	for _, suffix := range dirtySuffixes {
		if strings.HasSuffix(v, suffix) {
			return true
		}
	}
	return false
}

// resolveBuildMetadata is the pure precedence resolver: it performs no
// I/O and never inspects the filesystem, the network, or a VCS binary. It
// takes exactly the values a caller has already gathered — the two
// linker-injection points (defaulting to "dev"/"none" when the binary was
// not built with -ldflags) and info, this process's own build information
// (nil when unavailable) — so every precedence branch is deterministically
// testable against a synthetic debug.BuildInfo value, without replacing
// runtime/debug.ReadBuildInfo's own process-wide state.
//
// Version: the linker version wins unless it is still the unbuilt
// placeholder "dev", in which case an installed module version takes over
// if Go embedded one that is not itself the "(devel)" placeholder;
// otherwise "dev" is the resolved version.
//
// Commit: the linker commit wins unless it is still the unbuilt
// placeholder "none", in which case an embedded vcs.revision build
// setting takes over; otherwise commit is left empty rather than
// rendering the placeholder.
//
// Modified: true when the resolved version already carries one of
// dirtySuffixes, or when Go's own vcs.modified build setting is "true".
func resolveBuildMetadata(linkerVersion, linkerCommit string, info *debug.BuildInfo) buildMetadata {
	version := linkerVersion
	if version == "" || version == "dev" {
		if mv := moduleVersion(info); mv != "" {
			version = mv
		} else {
			version = "dev"
		}
	}

	commit := ""
	if linkerCommit != "" && linkerCommit != "none" {
		commit = linkerCommit
	} else if rev := buildSetting(info, "vcs.revision"); rev != "" {
		commit = rev
	}

	modified := hasDirtySuffix(version) || buildSetting(info, "vcs.modified") == "true"

	return buildMetadata{Version: version, Commit: commit, Modified: modified}
}

// moduleVersion returns info.Main.Version, or "" if info is nil or the
// version is empty or the Go "(devel)" sentinel — neither of which is
// release identity.
func moduleVersion(info *debug.BuildInfo) string {
	if info == nil {
		return ""
	}
	v := info.Main.Version
	if v == "" || v == "(devel)" {
		return ""
	}
	return v
}

// buildSetting returns the value of the named key in info.Settings, or ""
// if info is nil or the key is absent.
func buildSetting(info *debug.BuildInfo, key string) string {
	if info == nil {
		return ""
	}
	for _, s := range info.Settings {
		if s.Key == key {
			return s.Value
		}
	}
	return ""
}

// currentBuildMetadata is the thin production wrapper: it reads the
// process's real build information exactly once and resolves it against
// the linker-injected version/commit vars, so callers never call
// debug.ReadBuildInfo themselves.
func currentBuildMetadata() buildMetadata {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		info = nil
	}
	return resolveBuildMetadata(version, commit, info)
}

// renderVersion writes m's one-line human-readable form to w:
// "qunerve <version> [(commit <revision>[, modified])]". An empty Commit
// omits the whole parenthesized clause — never rendering "commit none" —
// and a Modified version that already carries one of dirtySuffixes does
// not also append ", modified", since that would duplicate what the
// version string itself already shows.
func renderVersion(w io.Writer, m buildMetadata) {
	var b strings.Builder
	b.WriteString("qunerve ")
	b.WriteString(m.Version)
	if m.Commit != "" {
		b.WriteString(" (commit ")
		b.WriteString(m.Commit)
		if m.Modified && !hasDirtySuffix(m.Version) {
			b.WriteString(", modified")
		}
		b.WriteString(")")
	}
	fmt.Fprintln(w, b.String())
}
