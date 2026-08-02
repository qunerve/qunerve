package compose

import (
	"fmt"

	"github.com/qunerve/qunerve/internal/core/callerid"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/project"
)

// resolveCallerIdentity builds this runtime's signer and verifier from the
// identity material the configuration resolved. Both are nil when the
// deployment issues no identities: such a runtime signs nothing and verifies
// nothing, and every caller it delivers is unverified.
//
// The material is taken from cfg.Identity rather than from the peering block,
// so a broker-only sidecar signs its invocations too. A sidecar that cannot
// sign is a deliberate outcome only where assertions are not required; where
// they are, NewRuntime refuses to start rather than emit calls no callee can
// attribute.
func resolveCallerIdentity(cfg *project.RuntimeConfig) (*callerid.Signer, engine.CallerVerifier, error) {
	if cfg.Identity == nil {
		return nil, nil, nil
	}
	signer, err := callerid.NewSigner(cfg.NodeID, cfg.Identity.Certificate)
	if err != nil {
		return nil, nil, fmt.Errorf("caller identity setup failed: %w", err)
	}
	verifier, err := callerid.NewVerifier(cfg.Identity.CA, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("caller identity setup failed: %w", err)
	}
	return signer, callerid.EngineVerifier(verifier), nil
}

// signCalls layers assertion signing over eng, or returns it unchanged when
// this runtime has no identity to sign with.
func signCalls(eng engine.Engine, signer *callerid.Signer) engine.Engine {
	if signer == nil {
		return eng
	}
	return callerid.WrapEngine(eng, signer)
}
