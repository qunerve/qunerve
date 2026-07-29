// Package project manages Qunerve project configuration, auth binding and
// configuration, sidecar declarations, and verified runtime resolution. It
// discovers a project, strictly decodes its schemas, and resolves the
// auth material a caller's scope asks for without importing or invoking
// authority-side issuance code.
//
// It never creates auth material and never writes into an auth
// domain. It may import internal/auth/layout, because resolving a path
// grants no capability, and internal/auth/badge, because verifying a
// badge needs only a public key — never internal/auth/workspace or
// internal/auth/identity, which hold signing keys. That restriction is
// checked by an import-graph test, not left to review.
//
// Where this package's own checks duplicate logic that already exists in
// internal/auth/workspace — decoding an operator or account JWT,
// reading an Ed25519 verifier — that duplication is deliberate: the
// alternative is importing a package that holds the authority, which a
// project must never be able to reach.
package project
