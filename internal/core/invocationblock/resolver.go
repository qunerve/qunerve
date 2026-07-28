package invocationblock

import (
	"fmt"

	"github.com/qunerve/qunerve/internal/core/control"
)

// Policy is the resolved invocation-block desired state: whether the
// fleet-wide rule is set, and the set of denied target service names.
type Policy struct {
	Global         bool
	DeniedServices map[string]struct{}
}

// Resolver implements control.PolicyResolver for the invocation-block
// feature: it turns the watched block.> snapshot into a Policy.
type Resolver struct{}

// Resolve parses and decodes every entry, failing the whole candidate on the
// first error — a single malformed key must not silently drop from the
// resolved policy: the reconciler only ever publishes a fully-resolved
// snapshot, so this resolver's own error is enough to keep the prior
// snapshot in effect. A Deny: false entry is still parsed and decoded — that's what
// makes an explicit deny: false record validate cleanly — but contributes
// nothing to the resulting Policy, which is what lets it clear exactly its
// own key without overriding another matching denial rule.
func (Resolver) Resolve(snapshot map[string]control.Envelope) (any, error) {
	policy := Policy{DeniedServices: map[string]struct{}{}}
	for raw, env := range snapshot {
		key, err := ParseKey(raw)
		if err != nil {
			return nil, err
		}
		payload, err := DecodePayload(env)
		if err != nil {
			return nil, fmt.Errorf("invocationblock: key %q: %w", raw, err)
		}
		if !payload.Deny {
			continue
		}
		switch key.Scope {
		case ScopeGlobal:
			policy.Global = true
		case ScopeService:
			policy.DeniedServices[key.ServiceName] = struct{}{}
		}
	}
	return policy, nil
}

var _ control.PolicyResolver = Resolver{}
