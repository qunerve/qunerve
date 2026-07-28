package grpcadapter

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/ports"
)

// TestToStatusMapping pins toStatus's error model table.
func TestToStatusMapping(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"admission denied", engine.ErrAdmissionDenied, codes.PermissionDenied},
		{"wrapped admission denied", fmt.Errorf("%w: invocation block active", engine.ErrAdmissionDenied), codes.PermissionDenied},
		{"broker unreachable", ports.ErrBrokerUnavailable, codes.Unavailable},
		{"wrapped broker unreachable", fmt.Errorf("publish: %w: conn closed", ports.ErrBrokerUnavailable), codes.Unavailable},
		{"no responder", ports.ErrNoResponder, codes.Unavailable},
		{"deadline expired", context.DeadlineExceeded, codes.DeadlineExceeded},
		{"handler failure", &engine.HandlerError{Message: "boom"}, codes.Unknown},
		{"unknown state key", ports.ErrKeyNotFound, codes.NotFound},
		{"CAS conflict", ports.ErrVersionConflict, codes.Aborted},
		{"malformed request", fmt.Errorf("%w: empty topic", engine.ErrInvalidArgument), codes.InvalidArgument},
		{"cancelled", context.Canceled, codes.Canceled},
		{"anything else", errors.New("surprise"), codes.Internal},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, ok := status.FromError(toStatus(tt.err))
			if !ok {
				t.Fatal("toStatus did not return a gRPC status error")
			}
			if st.Code() != tt.want {
				t.Errorf("code = %v, want %v", st.Code(), tt.want)
			}
		})
	}

	t.Run("handler message is the status message", func(t *testing.T) {
		st, _ := status.FromError(toStatus(&engine.HandlerError{Message: "inventory exhausted"}))
		if st.Message() != "inventory exhausted" {
			t.Errorf("message = %q, want the raw handler error string", st.Message())
		}
	})
}
