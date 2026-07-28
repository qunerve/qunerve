package compose

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/qunerve/qunerve/internal/core/control"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/core/invocationblock"
)

// InvocationBlockMaxDisconnected is invocation block's own fixed
// disconnection cutoff. It lives here rather than in the freshness-guard
// mechanism itself because that mechanism fixes no cutoff value of its
// own — each feature that uses it makes that call at its own composition
// site, and this is invocation block's.
const InvocationBlockMaxDisconnected = 60 * time.Second

// Option configures optional NewRuntime behavior not driven by cfg alone.
type Option func(*runtimeOptions)

type runtimeOptions struct {
	controlKeyOrPrefix string
	controlResolver    control.PolicyResolver
	controlPolicy      control.AdmissionPolicy
}

// withInvocationBlock supplies the invocation-block feature's own resolver
// and policy to the reconciliation mechanism. Unexported and argument-free:
// activation is mandatory, so NewRuntime applies this to itself
// unconditionally rather than a caller selecting it — and this feature has
// no runtime-scoped rules, so there is no per-call value to parameterize it
// with. controlPolicy is set to the feature's own AdmissionPolicy here, not
// yet wrapped in a FreshnessGuard — NewRuntime does that once it has built
// the shared clock both the guard and the reconciler must agree on.
func withInvocationBlock() Option {
	return func(o *runtimeOptions) {
		o.controlKeyOrPrefix = invocationblock.WatchPrefix
		o.controlResolver = invocationblock.Resolver{}
		o.controlPolicy = invocationblock.AdmissionPolicy{}
	}
}

// controlGateAdapter bridges internal/core/control's PolicyResolver/
// AdmissionPolicy pair to engine.AdmissionGate — the one place that
// connects the control mechanism's resolved policy to the engine's actual
// enforcement point. internal/core/engine never imports internal/core/
// control; this adapter is the translation.
type controlGateAdapter struct {
	reconciler *control.Reconciler
	policy     control.AdmissionPolicy
	log        *slog.Logger
}

func (a *controlGateAdapter) Allow(ctx context.Context, req engine.AdmissionRequest) error {
	// Field-by-field, deliberately, not a shared type: engine and control
	// are independently-owned core packages, and control must not import
	// engine merely to reuse this shape. compose is the one place
	// permitted to import both and bridge them.
	creq := control.AdmissionRequest{ServiceName: req.ServiceName, Method: req.Method, Metadata: req.Metadata}
	// Policy and freshness must come from one Decision() call, not two
	// separate reads — otherwise a policy from one moment could be
	// paired with staleness/connectivity info from another.
	policy, freshness := a.reconciler.Decision()
	if err := a.policy.Allow(ctx, policy, creq, freshness); err != nil {
		// %w wraps err itself, not just its text, so a stale-control
		// denial stays classifiable with errors.As downstream — the
		// previous "%w: %v" form discarded that chain.
		var denial *control.AdmissionDenial
		if errors.As(err, &denial) {
			a.log.Warn("admission denied", "reason", string(denial.Reason), "service", req.ServiceName)
		}
		return fmt.Errorf("%w: %w", engine.ErrAdmissionDenied, err)
	}
	return nil
}
