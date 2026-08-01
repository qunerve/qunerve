package embedded

import (
	"errors"
	"fmt"

	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/ports"
	qunerve "github.com/qunerve/qunerve/pkg/sdk/go"
)

// mapErr translates the engine's transport-neutral failure taxonomy straight
// into the SDK's sentinel errors — the direct-path equivalent of the sidecar
// round trip (engine sentinel → gRPC status → SDK error). The two
// mappings must agree under errors.Is; the dual-mode suite in test/clienttest
// enforces it. Context errors pass through untouched: sidecar mode restores
// them from status codes, embedded mode never loses them.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	var handlerErr *engine.HandlerError
	switch {
	case errors.As(err, &handlerErr):
		return &qunerve.HandlerError{Message: handlerErr.Message}
	case errors.Is(err, engine.ErrInvalidArgument):
		return fmt.Errorf("%w: %s", qunerve.ErrInvalidArgument, err)
	case errors.Is(err, ports.ErrNoResponder),
		errors.Is(err, ports.ErrBrokerUnavailable):
		return fmt.Errorf("%w: %s", qunerve.ErrUnavailable, err)
	case errors.Is(err, ports.ErrKeyNotFound):
		return fmt.Errorf("%w: %s", qunerve.ErrNotFound, err)
	case errors.Is(err, ports.ErrVersionConflict):
		return fmt.Errorf("%w: %s", qunerve.ErrConflict, err)
	case errors.Is(err, ports.ErrTooLarge):
		return fmt.Errorf("%w: %s", qunerve.ErrTooLarge, err)
	default:
		return err
	}
}
