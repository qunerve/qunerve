// Package status implements `qunerve status`: reporting how a project
// resolves its auth — the domain it is bound to, each declared sidecar's
// badge, and any issued badge no declaration claims.
//
// It runs inside a project and consumes only material an authority already
// issued. It resolves issued paths and verifies badge signatures, and never
// reaches the packages holding signing keys. It reports what it finds rather
// than repairing it: a project that fails to resolve is described, not fixed.
package status
