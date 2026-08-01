package sidecar

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	runtimev1 "github.com/qunerve/qunerve/api/runtime/v1"
	"github.com/qunerve/qunerve/internal/config"
	"github.com/qunerve/qunerve/internal/core/payload"
	qunerve "github.com/qunerve/qunerve/pkg/sdk/go"
)

// Options carries the optional construction parameters; the zero value is
// valid. The required parameter — the sidecar's socket path — is positional
// on NewClient.
type Options struct {
	// Info describes this application to the runtime and the mesh.
	// Optional; Info.InstanceID is generated when empty. It is held
	// locally by this client and is not sent to the sidecar.
	Info qunerve.Info
}

// NewClient returns a Client backed by the local sidecar's Unix Domain Socket
// (sidecar mode). socketPath must match the sidecar's node.ipc_socket_path.
func NewClient(socketPath string, opts Options) (qunerve.Client, error) {
	if socketPath == "" {
		return nil, errors.New("qunerve: sidecar socket path is required")
	}
	if opts.Info.InstanceID == "" {
		opts.Info.InstanceID = qunerve.NewID()
	}
	conn, err := grpc.NewClient("unix://"+socketPath,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		// Sized above any limit the runtime can resolve, so an oversized
		// message is reported by the runtime — which names both sizes — and
		// never by this connection.
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(payload.TransportRailBytes),
			grpc.MaxCallSendMsgSize(payload.TransportRailBytes),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("qunerve: dial sidecar socket %s: %w", socketPath, err)
	}
	return &grpcClient{conn: conn, rt: runtimev1.NewQunerveRuntimeClient(conn), info: opts.Info}, nil
}

// NewClientFromConfigFile returns a Client dialing the socket named by
// node.ipc_socket_path in the same YAML file the sidecar daemon consumes,
// so one configuration drives both sides of the socket.
func NewClientFromConfigFile(path string) (qunerve.Client, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("qunerve: sidecar config: %w", err)
	}
	return NewClient(cfg.Node.IPCSocketPath, Options{})
}

type grpcClient struct {
	conn *grpc.ClientConn
	rt   runtimev1.QunerveRuntimeClient
	info qunerve.Info // held locally; not sent to the sidecar

	// limits caches what the runtime reported. The runtime resolves its
	// policy once at startup and holds it for its lifetime, so a value read
	// here stays correct until this client's connection is replaced.
	limitsMu sync.Mutex
	limits   *qunerve.Limits
}

var _ qunerve.Client = (*grpcClient)(nil)

func (c *grpcClient) Close() error { return c.conn.Close() }

func (c *grpcClient) Invoke(ctx context.Context, service, method string, payload []byte, metadata map[string]string) ([]byte, map[string]string, error) {
	res, err := c.rt.Invoke(ctx, &runtimev1.InvokeRequest{
		ServiceName: service,
		Method:      method,
		Payload:     payload,
		Metadata:    metadata,
		// The client's own declared name, which the sidecar signs into the
		// caller assertion it attaches. Info.Name is the application's
		// client-level declaration: an Invoke is not associated with any
		// Serve registration — one client may hold several or none — so
		// there is no registration to read it from.
		CallerService: c.info.Name,
	})
	if err != nil {
		return nil, nil, fromStatus(err)
	}
	return res.Payload, res.Metadata, nil
}

func (c *grpcClient) Serve(ctx context.Context, service string, handler qunerve.InvocationHandler) error {
	stream, err := c.rt.Serve(ctx)
	if err != nil {
		return fromStatus(err)
	}
	if err := stream.Send(&runtimev1.ServeToSidecar{
		Msg: &runtimev1.ServeToSidecar_Registration{
			Registration: &runtimev1.Registration{ServiceName: service},
		},
	}); err != nil {
		return fromStatus(err)
	}

	// Handlers run concurrently; results funnel through one sender goroutine
	// because client streams are not safe for concurrent Send. senderClosed
	// unblocks handlers if the sender dies mid-stream, so inFlight.Wait()
	// below cannot deadlock.
	results := make(chan *runtimev1.InvocationResult)
	senderClosed := make(chan struct{})
	sendDone := make(chan error, 1)
	go func() {
		defer close(senderClosed)
		for res := range results {
			if err := stream.Send(&runtimev1.ServeToSidecar{
				Msg: &runtimev1.ServeToSidecar_Result{Result: res},
			}); err != nil {
				sendDone <- err
				return
			}
		}
		sendDone <- nil
	}()

	var inFlight sync.WaitGroup
	recvErr := func() error {
		for {
			in, err := stream.Recv()
			if err != nil {
				return err
			}
			inFlight.Add(1)
			go func() {
				defer inFlight.Done()
				result := &runtimev1.InvocationResult{InvocationId: in.InvocationId}
				payload, err := handler(ctx, qunerve.Invocation{
					Method:             in.Request.Method,
					Payload:            in.Request.Payload,
					Metadata:           in.Request.Metadata,
					Caller:             callerOf(in.Caller),
					CallerInvocationID: in.CallerInvocationId,
				})
				if err != nil {
					result.Error = err.Error()
				} else {
					result.Payload = payload
				}
				select {
				case results <- result:
				case <-ctx.Done():
				case <-senderClosed:
				}
			}()
		}
	}()
	inFlight.Wait()
	close(results)
	<-sendDone

	// Context cancellation is the normal way to stop serving.
	if ctx.Err() != nil {
		return nil
	}
	return fromStatus(recvErr)
}

func (c *grpcClient) Publish(ctx context.Context, topic string, payload []byte, metadata map[string]string) (string, error) {
	res, err := c.rt.Publish(ctx, &runtimev1.PublishRequest{
		Topic:    topic,
		Payload:  payload,
		Metadata: metadata,
	})
	if err != nil {
		return "", fromStatus(err)
	}
	return res.MessageId, nil
}

func (c *grpcClient) Subscribe(ctx context.Context, topic, consumerGroup string, handler qunerve.EventHandler) error {
	stream, err := c.rt.Subscribe(ctx, &runtimev1.SubscribeRequest{
		Topic:         topic,
		ConsumerGroup: consumerGroup,
	})
	if err != nil {
		return fromStatus(err)
	}
	for {
		envelope, err := stream.Recv()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fromStatus(err)
		}
		// Handler errors are surfaced to the app via its own logging; there
		// is no application-level ack.
		_ = handler(ctx, qunerve.Event{
			ID:       envelope.MessageId,
			Topic:    envelope.Topic,
			Payload:  envelope.Payload,
			Metadata: envelope.Metadata,
		})
	}
}

func (c *grpcClient) GetState(ctx context.Context, key string) (qunerve.State, error) {
	res, err := c.rt.GetState(ctx, &runtimev1.GetStateRequest{Key: key})
	if err != nil {
		return qunerve.State{}, fromStatus(err)
	}
	return qunerve.State{Value: res.Value, Version: res.Version}, nil
}

func (c *grpcClient) SetState(ctx context.Context, key string, value []byte, expectedVersion int64) (int64, error) {
	res, err := c.rt.SetState(ctx, &runtimev1.SetStateRequest{
		Key:             key,
		Value:           value,
		ExpectedVersion: expectedVersion,
	})
	if err != nil {
		return 0, fromStatus(err)
	}
	return res.Version, nil
}

// Limits reads the runtime's bounds over Status. The runtime resolves them
// once at startup, so the result is cached after the first successful call
// rather than re-read per send.
func (c *grpcClient) Limits(ctx context.Context) (qunerve.Limits, error) {
	c.limitsMu.Lock()
	defer c.limitsMu.Unlock()
	if c.limits != nil {
		return *c.limits, nil
	}
	res, err := c.rt.Status(ctx, &runtimev1.StatusRequest{})
	if err != nil {
		return qunerve.Limits{}, fromStatus(err)
	}
	l := res.GetPayloadLimits()
	if l == nil {
		return qunerve.Limits{}, errors.New("qunerve: runtime reported no payload limits")
	}
	lim := qunerve.Limits{
		MaxPayloadBytes:    l.GetMaxPayloadBytes(),
		MaxMetadataBytes:   l.GetMaxMetadataBytes(),
		MaxMetadataEntries: l.GetMaxMetadataEntries(),
	}
	c.limits = &lim
	return lim, nil
}

func (c *grpcClient) DeleteState(ctx context.Context, key string) error {
	if _, err := c.rt.DeleteState(ctx, &runtimev1.DeleteStateRequest{Key: key}); err != nil {
		return fromStatus(err)
	}
	return nil
}

// fromStatus translates canonical sidecar status codes into the SDK's
// idiomatic sentinel errors.
func fromStatus(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.NotFound:
		return fmt.Errorf("%w: %s", qunerve.ErrNotFound, st.Message())
	case codes.Aborted:
		return fmt.Errorf("%w: %s", qunerve.ErrConflict, st.Message())
	case codes.ResourceExhausted:
		return fmt.Errorf("%w: %s", qunerve.ErrTooLarge, st.Message())
	case codes.Unavailable:
		return fmt.Errorf("%w: %s", qunerve.ErrUnavailable, st.Message())
	case codes.InvalidArgument:
		return fmt.Errorf("%w: %s", qunerve.ErrInvalidArgument, st.Message())
	case codes.Unknown:
		return &qunerve.HandlerError{Message: st.Message()}
	case codes.DeadlineExceeded:
		return context.DeadlineExceeded
	case codes.Canceled:
		return context.Canceled
	default:
		return errors.New("qunerve: " + st.String())
	}
}

// callerOf translates the runtime's statement of who is calling. A stream
// from a runtime that predates caller identity carries none, which reads as
// an unverified caller — the same shape a deployment admitting unasserted
// calls delivers.
func callerOf(c *runtimev1.CallerIdentity) qunerve.Caller {
	if c == nil {
		return qunerve.Caller{}
	}
	return qunerve.Caller{NodeID: c.NodeId, ServiceName: c.ServiceName, Verified: c.Verified}
}
