// Package sidecar is the sidecar-mode adapter of the SDK Client port
// (pkg/sdk/go): a lightweight gRPC-over-UDS wrapper around the sidecar's
// contract. Its embedded-mode counterpart lives in pkg/sdk/go/embedded;
// application code depends on the port and picks an adapter at compile
// time.
package sidecar
