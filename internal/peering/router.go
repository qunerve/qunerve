package peering

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	peeringv1 "github.com/qunerve/qunerve/api/peering/v1"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/ports"
)

// router implements ports.PeerRouter: route lookup, lazy session
// acquisition, and the at-most-once commit point.
type router struct {
	log      *slog.Logger
	table    *routeTable
	sessions *sessionManager
	newID    func() string
}

var _ ports.PeerRouter = (*router)(nil)

// InvokeDirect forwards one call over a direct peer session.
//
// attempted == false covers exactly the pre-attempt failures: no selected
// route, a draining or backoff session, or a stream that could not be
// acquired. From the moment session.invoke is
// entered, attempted == true and the outcome is final — an ambiguous
// failure surfaces to the application as unavailable, never as a silent
// broker retry.
func (r *router) InvokeDirect(ctx context.Context, serviceName, method string, payload []byte, metadata map[string]string) ([]byte, map[string]string, bool, error) {
	ep := r.table.Pick(serviceName)
	if ep == nil {
		return nil, nil, false, nil
	}

	sess, err := r.sessions.session(ctx, ep.NodeID, ep.Address)
	if err != nil {
		// Dial, draining, and backoff failures all precede transmission.
		r.log.Debug("peering: pre-attempt failure, broker fallback",
			"service", serviceName, "peer", ep.NodeID, "err", err)
		return nil, nil, false, err
	}

	// Commit point. The invocation ID is the one already assigned for this
	// call, so the request names the same invocation the caller assertion
	// travelling in metadata binds; only a call made with no signing layer
	// in front of it falls back to an ID minted here.
	invocationID := metadata[engine.MetaInvocation]
	if invocationID == "" {
		invocationID = r.newID()
	}
	resp, err := sess.invoke(ctx, &peeringv1.PeerInvokeRequest{
		InvocationId: invocationID,
		ServiceName:  serviceName,
		Method:       method,
		Payload:      payload,
		Metadata:     metadata,
	})
	if err != nil {
		return nil, nil, true, fromPeerStatus(err)
	}
	return resp.Payload, resp.Metadata, true, nil
}

// fromPeerStatus maps peering wire statuses back onto the engine's error
// taxonomy so the calling application observes the same failures on both
// routing paths.
func fromPeerStatus(err error) error {
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.PermissionDenied:
		return fmt.Errorf("%w: %s", engine.ErrAdmissionDenied, st.Message())
	case codes.NotFound:
		return ports.ErrNoResponder
	case codes.Unknown:
		return &engine.HandlerError{Message: st.Message()}
	case codes.Canceled:
		return context.Canceled
	case codes.DeadlineExceeded:
		return context.DeadlineExceeded
	default:
		// Everything else — including a connection lost mid-call — is the
		// ambiguous case: unavailable to the application.
		return errors.Join(ports.ErrBrokerUnavailable, errors.New(st.Message()))
	}
}
