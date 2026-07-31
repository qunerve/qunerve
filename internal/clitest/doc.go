// Package clitest builds real on-disk fixtures for the qunerve command
// packages' tests: a complete auth domain and a project bound to it, created
// through the same packages the CLI itself uses rather than hand-written
// files, so a test exercises the layout commands actually produce.
//
// It is test support: no production code path reaches it, and nothing it
// builds is used outside a test.
package clitest
