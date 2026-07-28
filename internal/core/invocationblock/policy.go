package invocationblock

import (
	"context"
	"errors"
	"fmt"

	"github.com/qunerve/qunerve/internal/core/control"
)

// ErrDenied is the sentinel every invocation-block admission denial wraps.
var ErrDenied = errors.New("invocationblock: invocation denied")

// AdmissionPolicy implements control.AdmissionPolicy for the invocation-block
// feature: deny wins, checking the fleet-wide rule then the target-service
// rule. It ignores Freshness entirely — staleness is control.FreshnessGuard's
// concern, not this policy's; composition wraps this type in a
// FreshnessGuard rather than this type reasoning about staleness itself.
type AdmissionPolicy struct{}

func (AdmissionPolicy) Allow(_ context.Context, rawPolicy any, req control.AdmissionRequest, _ control.Freshness) error {
	policy, ok := rawPolicy.(Policy)
	if !ok {
		return fmt.Errorf("invocationblock: unexpected policy type %T", rawPolicy)
	}
	if policy.Global {
		return fmt.Errorf("%w: global block", ErrDenied)
	}
	if _, denied := policy.DeniedServices[req.ServiceName]; denied {
		return fmt.Errorf("%w: service %q blocked", ErrDenied, req.ServiceName)
	}
	return nil
}

var _ control.AdmissionPolicy = AdmissionPolicy{}
