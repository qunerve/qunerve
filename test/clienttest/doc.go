// Package clienttest is the mode-agnostic Client scenario suite: the same
// behavioral checks run against every adapter of the SDK port — sidecar
// (gRPC over UDS) and embedded (in-process engine). Passing identically in
// both modes is the embedded-mode acceptance criterion; any future adapter
// registers here too.
package clienttest
