// Package workspace creates, validates, and modifies an auth domain: the
// authority that signs everything and the bundle subtree that consumers
// read.
//
// It is the authority side of the auth boundary. Nothing here takes
// bundle input, reads a project, or knows a project exists —
// identities are issuable the moment the authority exists, which is what lets
// an offline administrator run these operations and hand out only the
// resulting bundle/ tree.
//
// Because it holds and uses signing material, no project-side code may import
// this package. That rule is enforced mechanically against the project-side
// package tree, so a new import cannot quietly open the boundary.
package workspace
