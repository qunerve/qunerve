// Package callerid states who is calling, verifiably.
//
// A caller assertion is a signed statement that one sidecar, holding one
// identity certificate, issued one specific invocation on behalf of one
// application. The calling sidecar signs it with the private key backing its
// identity certificate; the receiving sidecar verifies it before the
// invocation reaches application code.
//
// Two facts travel together and are not equally strong. The node identity is
// bound to the signing certificate and cannot be forged by anything short of
// possessing that key. The caller's service name is declared by the calling
// application over its sidecar's local socket, so within one sidecar's trust
// boundary an application can name a peer application; signing it makes the
// declaration unalterable in transit, not authoritative about which
// application produced it. Deployments needing stronger separation run one
// application per sidecar.
//
// The signature covers the whole call — node identity, caller service, callee
// service, method, invocation ID, and a digest of the payload — so an
// assertion cannot be lifted from one invocation and attached to another with
// different contents. It is not a nonce: an identical request replayed inside
// the skew window still verifies, which is a duplicate of a call the signer
// genuinely made rather than a false attribution.
//
// The assertion carries its own certificate chain. A certificate authority
// validates a chain but cannot identify which key produced a signature, and
// over a message broker the receiver has no transport certificate to consult,
// so the chain must travel with the statement it authenticates.
package callerid
