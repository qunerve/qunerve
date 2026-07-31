// Package sidecar implements `qunerve sidecar`: declaring sidecars in a
// project and supervising the local processes that run them, including
// starting them in the foreground or detached, tracking and reclaiming
// instances, tailing their logs, and stopping or removing them.
//
// It runs inside a project and consumes only material an authority already
// issued. It resolves issued paths and verifies badge signatures, and never
// reaches the packages holding signing keys, so no command here can create an
// identity or issue a credential.
package sidecar
