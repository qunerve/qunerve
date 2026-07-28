// Package natspki generates throwaway certificate authorities, TLS leaf
// certificates, and NATS Operator/Account/User trust material. It is the
// shared crypto/x509 and nkeys/jwt implementation used by security identity
// issuance and test fixtures, kept in one place so they cannot drift apart.
// It is not a general-purpose PKI or issuance toolkit: this only generates
// material, it doesn't decide trust policy, serve requests, or manage
// custody.
package natspki
