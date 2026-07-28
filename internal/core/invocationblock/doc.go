// Package invocationblock implements the durable invocation-block feature:
// denying new unary invocations fleet-wide or per service, built on the
// distributed control-plane mechanism in internal/core/control.
//
// Each file groups one concern: key.go (parsing a control key into its
// scope), payload.go (decoding and validating the envelope's wire shape),
// resolver.go (control.PolicyResolver: snapshot to Policy), policy.go
// (control.AdmissionPolicy: the actual allow/deny decision), retry.go
// (this feature's fixed startup retry configuration).
package invocationblock
