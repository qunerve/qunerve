// Package domain implements the security-domain half of the qunerve CLI:
// the commands that run inside a domain and create or replace security
// material.
//
// It is split from project-side commands so the security-material boundary is
// machine-checkable. This package may import anything under internal/auth;
// the project-side command packages may not import packages that hold signing keys, and the
// Makefile's import-graph check fails if that direction is violated.
//
// Nothing here reads a project, takes a deployment name, or requires a
// deployment to exist.
package auth
