// Package identity issues the cryptographic material a security domain is
// made of: two certificate authorities, the NATS operator and account trust,
// the badge-signing keypair, and the leaf certificates and credentials
// derived from them.
//
// It issues and nothing else. Verification lives in the badge package, which
// project-side code may import freely because a verifier is a public key.
// This package holds signing keys, so no project-side code may import it at
// all — a boundary the import-graph check in the Makefile enforces rather
// than leaving to review.
//
// Authorities live for five years, renewable identities for ninety days, and
// bootstrap material until its signing CA's exact expiry instant because no
// bootstrap reissue command exists.
package identity
