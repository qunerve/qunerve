// Package project discovers a Qunerve deployment project, strictly decodes
// its schemas, and resolves the security material a caller's scope asks for
// without importing or invoking authority-side issuance code.
//
// It never creates security material and never writes into a security
// domain. It may import internal/security/layout, because resolving a path
// grants no capability, and internal/security/badge, because verifying a
// badge needs only a public key — never internal/security/workspace or
// internal/security/identity, which hold signing keys. That restriction is
// checked by an import-graph test, not left to review.
//
// Where this package's own checks duplicate logic that already exists in
// internal/security/workspace — decoding an operator or account JWT,
// reading an Ed25519 verifier — that duplication is deliberate: the
// alternative is importing a package that holds the authority, which a
// project must never be able to reach.
package project
