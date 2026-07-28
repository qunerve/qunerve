package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/qunerve/qunerve/internal/ports"
)

// validStateKey rejects empty keys and the reserved runtime prefix:
// `qunerve:` state keys belong to the runtime.
func validStateKey(key string) error {
	if key == "" {
		return fmt.Errorf("%w: state key must not be empty", ErrInvalidArgument)
	}
	if strings.HasPrefix(key, reservedName+":") {
		return fmt.Errorf("%w: state key %q uses the reserved prefix %q", ErrInvalidArgument, key, reservedName+":")
	}
	return nil
}

func (e *engineImpl) GetState(ctx context.Context, key string) ([]byte, int64, error) {
	if err := validStateKey(key); err != nil {
		return nil, 0, err
	}
	return e.state.Get(ctx, key)
}

func (e *engineImpl) SetState(ctx context.Context, key string, value []byte, expectedVersion int64) (int64, error) {
	if err := validStateKey(key); err != nil {
		return 0, err
	}
	return e.state.Set(ctx, &ports.StateItem{Key: key, Value: value, ExpectedVersion: expectedVersion})
}

func (e *engineImpl) DeleteState(ctx context.Context, key string) error {
	if err := validStateKey(key); err != nil {
		return err
	}
	return e.state.Delete(ctx, key)
}
