package peering

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	peeringv1 "github.com/qunerve/qunerve/api/peering/v1"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/ports"
)

// LocalDispatcher delivers a request arriving from a remote peer to a
// service registered in this process — the engine implements it. Declared
// here so the peering package depends on the engine's capability, not its
// package.
type LocalDispatcher interface {
	DispatchLocal(ctx context.Context, serviceName, method string, payload []byte, metadata map[string]string, peer *engine.PeerCall) ([]byte, map[string]string, error)
}

// Limits bound what remote peers can consume in this process. Exceeding
// any limit rejects the connection or stream with ResourceExhausted;
// callers treat it like any retryable routing failure.
type Limits struct {
	MaxConnections    int // max inbound peer connections (default 64)
	MaxStreamsPerPeer int // max concurrent streams per connection (default 128)
	MaxMessageBytes   int // max message size (default 16 MiB)
}

// DefaultLimits are the peering listener's default limits.
func DefaultLimits() Limits {
	return Limits{MaxConnections: 64, MaxStreamsPerPeer: 128, MaxMessageBytes: 16 << 20}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxConnections <= 0 {
		l.MaxConnections = d.MaxConnections
	}
	if l.MaxStreamsPerPeer <= 0 {
		l.MaxStreamsPerPeer = d.MaxStreamsPerPeer
	}
	if l.MaxMessageBytes <= 0 {
		l.MaxMessageBytes = d.MaxMessageBytes
	}
	return l
}

// server is the network-facing peering listener: it serves ONLY the
// peering API — never the app-facing SDK surface — and delivers inbound
// invokes through the engine's local dispatch.
type server struct {
	peeringv1.UnimplementedQunervePeeringServer

	log        *slog.Logger
	dispatcher LocalDispatcher
	sessions   *sessionManager
	limits     Limits

	grpcServer *grpc.Server
	inFlight   sync.WaitGroup
	rejections atomic.Int64
}

// newServer builds the peering listener. creds is nil for today's plaintext
// path (peering.tls unset); when non-nil, the listener requires and
// verifies every peer's client certificate before any RPC is served.
func newServer(dispatcher LocalDispatcher, sessions *sessionManager, limits Limits, creds credentials.TransportCredentials, log *slog.Logger) *server {
	s := &server{
		log:        log,
		dispatcher: dispatcher,
		sessions:   sessions,
		limits:     limits.withDefaults(),
	}
	opts := []grpc.ServerOption{
		grpc.MaxConcurrentStreams(uint32(s.limits.MaxStreamsPerPeer)),
		grpc.MaxRecvMsgSize(s.limits.MaxMessageBytes),
		grpc.MaxSendMsgSize(s.limits.MaxMessageBytes),
	}
	if creds != nil {
		opts = append(opts, grpc.Creds(creds))
	}
	s.grpcServer = grpc.NewServer(opts...)
	peeringv1.RegisterQunervePeeringServer(s.grpcServer, s)
	return s
}

// serve accepts peer connections on lis, bounding their count. Blocks until
// stop.
func (s *server) serve(lis net.Listener) error {
	return s.grpcServer.Serve(limitListener(lis, s.limits.MaxConnections, &s.rejections, s.log))
}

// Invoke delivers one forwarded call to the locally registered application.
// Error mapping mirrors the app-facing adapter so a remote caller and a
// broker caller observe the same failure taxonomy.
//
// Two transport facts travel inward with the call: the identity in the
// certificate presented on this connection, and the invocation this request
// names. Delivery checks both against the caller assertion the call carries,
// so a peer cannot assert an identity other than the one it authenticated as,
// nor name one invocation in the request while binding another in its
// assertion.
func (s *server) Invoke(ctx context.Context, req *peeringv1.PeerInvokeRequest) (*peeringv1.PeerInvokeResponse, error) {
	s.inFlight.Add(1)
	defer s.inFlight.Done()

	nodeID, err := peerNodeID(ctx)
	if err != nil {
		return nil, status.Error(codes.PermissionDenied, err.Error())
	}

	payload, meta, err := s.dispatcher.DispatchLocal(ctx,
		req.ServiceName, req.Method, req.Payload, req.Metadata,
		&engine.PeerCall{NodeID: nodeID, InvocationID: req.InvocationId})
	if err != nil {
		return nil, toPeerStatus(err)
	}
	return &peeringv1.PeerInvokeResponse{Payload: payload, Metadata: meta}, nil
}

// Control handles an inbound control channel: validate the peer's Hello,
// answer with ours, register the channel (collision rule), and pump its
// messages until it breaks.
func (s *server) Control(stream grpc.BidiStreamingServer[peeringv1.ControlMessage, peeringv1.ControlMessage]) error {
	first, err := stream.Recv()
	if err != nil {
		return status.Error(codes.InvalidArgument, "control stream closed before Hello")
	}
	hello := first.GetHello()
	if hello == nil {
		return status.Error(codes.InvalidArgument, "first control message must be Hello")
	}
	if hello.ProtocolVersion != protocolVersion {
		return status.Errorf(codes.FailedPrecondition, "unsupported peering protocol version %d", hello.ProtocolVersion)
	}
	// Hello.NodeId is the peer's own claim, unverified on its own — nothing
	// stops a connection from a
	// legitimate domain member C claiming to be B. Over mTLS, the
	// certificate C actually presented (and that the listener already
	// verified chains to the peering CA) is checked against that claim
	// here; a mismatch means this connection is not who its Hello says.
	if err := verifyHelloIdentity(stream.Context(), hello.NodeId); err != nil {
		return status.Error(codes.PermissionDenied, err.Error())
	}
	if err := stream.Send(helloMessage(s.sessions.nodeID)); err != nil {
		return err
	}

	done := make(chan struct{})
	closeFn := func() { close(done) }
	if !s.sessions.acceptControl(hello.NodeId, stream, closeFn) {
		// Lost the collision: the channel this node dialed survives.
		return nil
	}

	// Serve the winning channel until it breaks or is replaced.
	go func() {
		m := s.sessions
		m.mu.Lock()
		sess := m.sessions[hello.NodeId]
		m.mu.Unlock()
		m.serveControl(sess, stream)
		select {
		case <-done:
		default:
			close(done)
		}
	}()
	select {
	case <-done:
	case <-stream.Context().Done():
	}
	return nil
}

// drainAndStop finishes in-flight invokes within the drain deadline, then
// stops the listener — the callee side of withdraw.
func (s *server) drainAndStop(ctx context.Context) {
	finished := make(chan struct{})
	go func() {
		s.inFlight.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-ctx.Done():
		s.log.Warn("peering: drain deadline expired with invocations in flight")
	}
	s.grpcServer.Stop()
}

// toPeerStatus maps engine errors onto the peering wire. ErrNoResponder
// travels as NotFound — distinct from Unavailable, which the calling
// sidecar reserves for ambiguous transport failure. ErrAdmissionDenied
// travels as PermissionDenied — distinct from both, so a control-plane
// rejection is never mistaken for "nothing was there to answer" or an
// ordinary infrastructure failure.
func toPeerStatus(err error) error {
	switch {
	case errors.Is(err, engine.ErrAdmissionDenied), errors.Is(err, engine.ErrCallerUnverified):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, ports.ErrNoResponder):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, err.Error())
	default:
		var herr interface{ Error() string }
		if errors.As(err, &herr) {
			return status.Error(codes.Unknown, err.Error())
		}
		return status.Error(codes.Internal, err.Error())
	}
}

// limitListener caps concurrent inbound connections; excess connections
// are closed immediately and counted.
type connLimitListener struct {
	net.Listener
	sem        chan struct{}
	rejections *atomic.Int64
	log        *slog.Logger
}

func limitListener(l net.Listener, maxConns int, rejections *atomic.Int64, log *slog.Logger) net.Listener {
	return &connLimitListener{
		Listener:   l,
		sem:        make(chan struct{}, maxConns),
		rejections: rejections,
		log:        log,
	}
}

func (l *connLimitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &limitedConn{Conn: conn, release: func() { <-l.sem }}, nil
		default:
			l.rejections.Add(1)
			l.log.Warn("peering: inbound connection rejected, connection limit reached",
				"remote", conn.RemoteAddr())
			conn.Close() //nolint:errcheck // over-limit rejection
		}
	}
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}
