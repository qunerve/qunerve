// Package localroot coordinates the local Qunerve directory layout: a common
// root containing project/ (configuration and local runtime state) and, when
// local auth is used, auth/ (the local authority and its delivered artifacts).
// It is the explicit, privileged exception to the project-side boundary the
// Makefile's auth-import-check enforces: it reaches both internal/project
// and authority material (internal/auth/workspace,
// internal/auth/identity), which cmd/qunerve/project and internal/project
// themselves may never do; setup-import-check verifies that exception against
// the project-side package tree.
//
// This package intentionally does not implement cross-process locking or a
// crash-recovery protocol. Each operation stages what it creates in a
// temporary sibling directory and publishes it with an atomic,
// same-filesystem rename, but related publications are not serialized against
// concurrent changes to the same root. A failure during a multi-step
// composition is left in a state that a plain rerun can finish when it is safe
// to do so, or that is refused rather than guessed at.
package localroot
