// Package badge encodes, parses, and verifies Qunerve badges: a single
// actor's identity in one signed file.
//
// A badge is a NATS credential plus a name and a kind, signed by the domain
// so neither claim can be altered after issuance. It carries no endpoint —
// no URL, host, port, DNS or IP name, deployment name, or file path — which
// is what lets identities be issued before any deployment exists.
//
// This package holds no signing key and cannot issue anything. It produces
// the exact bytes to be signed and assembles a token from a signature
// obtained elsewhere; internal/security/identity does the signing, because
// that is where the key lives. Verification needs only a public key, so
// project-side code may import this package freely.
//
// # Verifying
//
// Parse performs structural checks and yields a token whose payload is not
// reachable. Only Verify returns claims, and it checks the signature against
// the byte range that was signed — as it appeared on disk, never a
// re-encoding of parsed values. Two documents that differ in whitespace or
// key order are different badges, and a re-encode before verification would
// let one stand in for the other.
//
// A verified badge is still only an authenticated envelope. The signature
// says the domain issued these bytes; it says nothing about whether an
// embedded certificate is well-formed, current, chains to the right
// authority, or belongs to the same actor as the signed name. Certificates
// answers those questions separately before exposing usable TLS material.
package badge
