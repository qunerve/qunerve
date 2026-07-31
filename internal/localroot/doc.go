// Package localroot coordinates the local Qunerve directory layout: a common
// root containing project/ (portable configuration), root-local .qunerve/
// runtime state, and, when local auth is used, auth/ (the local authority and
// its delivered artifacts).
// It is the explicit, privileged exception to the project-side boundary the
// Makefile's auth-import-check enforces: it reaches both internal/project
// and authority material (internal/auth/workspace,
// internal/auth/identity), which cmd/qunerve/project and internal/project
// themselves may never do; setup-import-check verifies that exception against
// the project-side package tree.
//
// Every mutation of one Qunerve root runs under internal/fstx's transaction
// lock, so two setup commands targeting the same root never interleave.
// Building an entirely new root stages its complete content beside the
// target path and reveals it with one rename; a failure before that rename
// leaves no trace of the root at all. Composing with an already-existing
// root — adding project/ to a generated auth/, or auth/ to an existing
// project/ — holds that root's own transaction lock for the duration of the
// composition, and content project.New and workspace.Create publish is
// covered by their own independent atomic-rename primitives. A failure
// during a multi-step composition is left in a state that a plain rerun can
// finish when it is safe to do so, or that is refused rather than guessed
// at.
package localroot
