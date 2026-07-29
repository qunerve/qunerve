// Package workspace creates, validates, and modifies a security domain: the
// authority that signs everything and the deployment subtree that consumers
// read.
//
// It is the authority side of the security boundary. Nothing here takes
// deployment input, reads a project, or knows a project exists —
// identities are issuable the moment the authority exists, which is what lets
// an offline administrator run these operations and hand out only the
// resulting deployment/ tree.
//
// Because it holds and uses signing material, no project-side code may import
// this package. The import-graph check in the Makefile enforces that rather
// than leaving it to review.
package workspace
