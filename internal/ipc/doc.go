// Package ipc manages the Unix Domain Socket lifecycle for the sidecar's
// local gRPC server. The socket is the local trust boundary: access is
// enforced by filesystem permissions, not authentication.
package ipc
