package control

import "context"

// PolicyResolver turns the reconciler's current keyed snapshot into a
// feature's own effective policy type. It receives the
// whole snapshot, not one envelope at a time, because a feature's
// precedence rules (e.g. a fleet-wide key overriding a service-level one)
// can require more than one key to decide what's effective. The reconciler
// owns revision handling and snapshot delivery; a feature owns what its
// keys mean and how they combine.
//
// snapshot is a copied, read-only view — Resolve must not retain or mutate
// it, since the reconciler's own copy keeps changing underneath as new
// revisions arrive.
type PolicyResolver interface {
	Resolve(snapshot map[string]Envelope) (any, error)
}

// AdmissionRequest mirrors engine.AdmissionRequest — kept as its own type,
// deliberately, so this package never imports internal/core/engine; compose.go
// bridges the two with a small adapter.
type AdmissionRequest struct {
	ServiceName string
	Method      string
	Metadata    map[string]string
}

// AdmissionPolicy makes the actual allow/deny decision. The reconciler owns
// exactly one resolved-policy value at a time (the output of the last
// successful Resolve, swapped atomically as new revisions land) and passes
// that same value into Allow alongside the freshness it was resolved
// under — one decision always reads one specific policy revision and its
// matching freshness together, never a mix of two.
type AdmissionPolicy interface {
	Allow(ctx context.Context, policy any, request AdmissionRequest, freshness Freshness) error
}
