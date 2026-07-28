// Package project implements the project half of the qunerve CLI: the
// commands that run inside a deployment and consume security material a
// domain already produced.
//
// It is split from domain-side commands so the security-material boundary is
// machine-checkable. This package, and internal/project which it calls into,
// may import internal/security/layout and internal/security/badge only — never
// internal/security/workspace or internal/security/identity, which hold
// signing keys. The Makefile's import-graph check fails if that direction is
// violated.
//
// Nothing here creates an identity, issues a certificate, or writes
// anything into a security domain.
package project
