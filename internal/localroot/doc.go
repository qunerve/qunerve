// Package localroot coordinates the local Qunerve directory layout: a common
// root containing project/ (portable configuration), root-local .qunerve/
// runtime state, and, when local auth is used, auth/ (the local authority and
// its delivered artifacts).
// It is the one package allowed to reach both internal/project and authority
// material (internal/auth/workspace, internal/auth/identity). Project-side
// code — the command packages under cmd/qunerve and internal/project — must
// never reach authority material, and must never import this package either,
// since doing
// so would give it that reach indirectly. Composing the two is the whole
// reason this package exists, so the exception stops here.
//
// Every mutation of one Qunerve root runs under internal/infra/fstx's transaction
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
