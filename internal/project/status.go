package project

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/qunerve/qunerve/internal/security/layout"
)

// SidecarStatus is what qunerve status reports about one declared sidecar:
// whether its badge fully resolved, and if not, why — the same message
// resolveSidecarBadge would have returned had this been a hard failure.
type SidecarStatus struct {
	Name    string
	Problem string // empty when the badge resolved cleanly
}

// BadgeStatus is what qunerve status reports about one badge with no
// matching declaration: it is unused, but status still resolves it so an
// expired, malformed, wrong-kind, or mismatched badge sitting
// unused in the tree is exactly the kind of fault status exists to surface.
type BadgeStatus struct {
	Name    string
	Problem string // empty when the badge resolved cleanly
}

// StatusReport is what a KindStatus Load produces: every declared sidecar
// and every badge on disk, each resolved on its own so one fault never
// hides another. Producing one performs no write of any kind — no repair,
// no cleanup — which is the whole point of a scope that reports rather than
// fails.
type StatusReport struct {
	Sidecars             []SidecarStatus
	UnusedSidecarBadges  []BadgeStatus
	UnusedOperatorBadges []BadgeStatus
}

// buildStatusReport enumerates sidecars/*.yaml and both badge directories,
// resolving each declared sidecar and each unused badge independently so
// one failure never hides another — the property that makes `qunerve
// status` useful precisely when something is wrong.
func buildStatusReport(projectDir string, dep layout.Deployment, policy tlsPolicy, anchors Anchors, now time.Time) *StatusReport {
	report := &StatusReport{}
	declared := map[string]bool{}

	sidecarsDir := filepath.Join(projectDir, "sidecars")
	entries, _ := os.ReadDir(sidecarsDir)
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" {
			continue
		}
		name := strings.TrimSuffix(entry.Name(), ".yaml")
		declared[name] = true

		status := SidecarStatus{Name: name}
		if _, err := resolveSidecarBadge(projectDir, dep, name, policy, anchors, now); err != nil {
			status.Problem = err.Error()
		}
		report.Sidecars = append(report.Sidecars, status)
	}
	sort.Slice(report.Sidecars, func(i, j int) bool { return report.Sidecars[i].Name < report.Sidecars[j].Name })

	report.UnusedSidecarBadges = resolveUnmatchedBadges(dep, layout.KindSidecar, declared, policy, anchors, now)
	// Nothing declares an operator the way sidecars/*.yaml declares a
	// sidecar, so every operator badge is resolved for visibility rather
	// than compared against a declaration.
	report.UnusedOperatorBadges = resolveUnmatchedBadges(dep, layout.KindOperator, nil, policy, anchors, now)

	return report
}

// resolveUnmatchedBadges lists and resolves every badge under kind that is
// not in declared. A badge with no matching declaration is not an error —
// it is unused and never deleted — but every badge is resolved, not merely
// named, so a corrupted or foreign
// one sitting unused is reported rather than silently passed over.
func resolveUnmatchedBadges(dep layout.Deployment, kind layout.Kind, declared map[string]bool, policy tlsPolicy, anchors Anchors, now time.Time) []BadgeStatus {
	dir, err := dep.BadgeKindDir(kind)
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []BadgeStatus
	for _, entry := range entries {
		name, ok := layout.BadgeName(entry.Name())
		if !ok || declared[name] {
			continue
		}
		status := BadgeStatus{Name: name}
		if _, err := resolveBadge(dep, kind, name, policy, anchors, now); err != nil {
			status.Problem = err.Error()
		}
		out = append(out, status)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
