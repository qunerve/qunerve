// Package layout is the single implementation of the security-domain
// directory layout. Every path under a domain root — authority material,
// trust anchors, badges, and broker material — is constructed here and
// nowhere else.
//
// Centralising it is what lets nothing under deployment/ contain a filesystem
// path. A consumer knows the operator JWT is at broker/operator.jwt because
// this package says so, not because a configuration file told it, so a domain
// created on one machine and mounted at a different location on another
// resolves identically without editing anything inside it.
//
// The package holds paths and permission modes only. It reads no files, opens
// no keys, and depends on nothing, which is why project-side code may import
// it freely: resolving a path grants no capability.
package layout
