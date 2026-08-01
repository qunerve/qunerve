package peering

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	peeringv1 "github.com/qunerve/qunerve/api/peering/v1"
	"github.com/qunerve/qunerve/internal/core/payload"
)

// protocolVersion is the peering protocol major version carried in Hello;
// a peer that does not speak it rejects the session.
const protocolVersion = 1

// Reconnect backoff: explicit window, jitter on (the gRPC default backoff
// jitters by ±20%), never trusted to defaults.
const (
	backoffBase = 1 * time.Second
	backoffMax  = 60 * time.Second
)

var (
	errSessionDraining = errors.New("peer session draining")
	errSessionBackoff  = errors.New("peer session in backoff")
	errVersionMismatch = errors.New("peering protocol version mismatch")
)

// controlChannel is either side of the bidirectional Control stream: the
// client stream when this node dialed it, the server stream when the peer
// did. The collision rule picks exactly one per pair; being bidirectional,
// the winner carries both directions' control messages.
type controlChannel interface {
	Send(*peeringv1.ControlMessage) error
	Recv() (*peeringv1.ControlMessage, error)
}

// peerSession is the peering relationship with one peer node: the lazily
// dialed client connection for this node's outbound invokes, plus the
// single control channel for the pair.
type peerSession struct {
	peerNodeID string

	mu       sync.Mutex
	conn     *grpc.ClientConn
	client   peeringv1.QunervePeeringClient
	control  controlChannel
	ctlOwner string // node ID that dialed the current control channel
	ctlClose func() // tears down the current control channel's transport
	draining bool
}

// sessionManager owns every peer session, keyed by stable node ID, and
// resolves control-channel collisions deterministically.
type sessionManager struct {
	nodeID string
	log    *slog.Logger
	table  *routeTable

	// dial is injectable for tests; defaults to dialing bound to the given
	// peer's identity via identity.
	dial func(peerNodeID, addr string) (*grpc.ClientConn, error)

	mu         sync.Mutex
	sessions   map[string]*peerSession
	collisions int
}

// newSessionManager builds the session manager. identity is nil for
// today's plaintext path (peering.tls unset); when non-nil, every dialed
// peer connection presents this sidecar's certificate and verifies the
// peer's against the peering CA — bound to the specific peer being dialed,
// so a certificate that chains to the peering CA but names a different peer
// is rejected rather than accepted as "some domain member."
func newSessionManager(nodeID string, table *routeTable, identity *dialIdentity, log *slog.Logger) *sessionManager {
	return &sessionManager{
		nodeID: nodeID,
		log:    log,
		table:  table,
		dial: func(peerNodeID, addr string) (*grpc.ClientConn, error) {
			return grpcDial(peerNodeID, addr, identity)
		},
		sessions: map[string]*peerSession{},
	}
}

// dialIdentity is the material a dialer presents and verifies with,
// loaded once and reused across every peer this node dials — never
// re-read from disk per dial, and never a single static credential shared
// across peers, since each dial binds it to a different expected identity.
type dialIdentity struct {
	cert tls.Certificate
	pool *x509.CertPool
}

// grpcDial opens the peer client connection, bound to peerNodeID when
// identity is non-nil (the mTLS path); plaintext (cleartext h2c, trusted
// networks only) otherwise. Retries are disabled so transparent
// transport-level retries cannot break the at-most-once contract, and the
// reconnect backoff window is set explicitly.
func grpcDial(peerNodeID, addr string, identity *dialIdentity) (*grpc.ClientConn, error) {
	var creds credentials.TransportCredentials
	if identity != nil {
		creds = clientCredentialsFor(identity.cert, identity.pool, peerNodeID)
	} else {
		creds = insecure.NewCredentials()
	}
	return grpc.NewClient(addr,
		grpc.WithTransportCredentials(creds),
		grpc.WithDisableRetry(),
		// The listener bounds inbound messages by configuration; the dialer
		// had no bound at all and so defaulted below it, which made a reply
		// larger than the default fail here rather than at either endpoint's
		// stated limit.
		grpc.WithDefaultCallOptions(
			grpc.MaxCallRecvMsgSize(payload.TransportRailBytes),
			grpc.MaxCallSendMsgSize(payload.TransportRailBytes),
		),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff: backoff.Config{
				BaseDelay:  backoffBase,
				Multiplier: backoff.DefaultConfig.Multiplier,
				Jitter:     backoff.DefaultConfig.Jitter,
				MaxDelay:   backoffMax,
			},
		}),
	)
}

// session returns the established session for the peer, dialing lazily on
// first use. Pre-attempt failures — draining sessions and connections in
// backoff — are reported as errors so the router can fall back to the
// broker without violating the commit point.
func (m *sessionManager) session(ctx context.Context, peerNodeID, addr string) (*peerSession, error) {
	m.mu.Lock()
	s := m.sessions[peerNodeID]
	if s == nil {
		s = &peerSession{peerNodeID: peerNodeID}
		m.sessions[peerNodeID] = s
	}
	m.mu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.draining {
		return nil, errSessionDraining
	}
	if s.conn == nil {
		conn, err := m.dial(peerNodeID, addr)
		if err != nil {
			return nil, fmt.Errorf("dial peer %s at %s: %w", peerNodeID, addr, err)
		}
		s.conn = conn
		s.client = peeringv1.NewQunervePeeringClient(conn)
		go m.runControl(s, addr)
	}
	// A connection in backoff is unusable for routing: calls must divert
	// immediately, never queue behind the retry.
	if s.conn.GetState() == connectivity.TransientFailure {
		return nil, fmt.Errorf("%w: peer %s", errSessionBackoff, peerNodeID)
	}
	return s, nil
}

// invoke forwards one call over the session. Crossing into this method is
// the commit point: any error from here on is final for the invocation and
// is returned to the caller, never retried elsewhere.
func (s *peerSession) invoke(ctx context.Context, req *peeringv1.PeerInvokeRequest) (*peeringv1.PeerInvokeResponse, error) {
	s.mu.Lock()
	client := s.client
	s.mu.Unlock()
	// grpc.WaitForReady is default-false: a connection that drops mid-call
	// fails fast rather than silently redialing and resending.
	return client.Invoke(ctx, req)
}

// runControl dials the pair's control channel from this side and serves it.
// The peer may dial its own; acceptControl resolves the collision.
func (m *sessionManager) runControl(s *peerSession, addr string) {
	ctx, cancel := context.WithCancel(context.Background())
	stream, err := s.client.Control(ctx)
	if err != nil {
		cancel()
		m.log.Warn("peering: control stream dial failed", "peer", s.peerNodeID, "err", err)
		return
	}
	if err := stream.Send(helloMessage(m.nodeID)); err != nil {
		cancel()
		return
	}
	first, err := stream.Recv()
	if err != nil || first.GetHello() == nil {
		cancel()
		m.log.Warn("peering: control handshake failed", "peer", s.peerNodeID, "err", err)
		return
	}
	if v := first.GetHello().ProtocolVersion; v != protocolVersion {
		cancel()
		m.log.Warn("peering: rejected session", "peer", s.peerNodeID, "err", errVersionMismatch, "peer_version", v)
		return
	}

	if !m.adoptControl(s, stream, m.nodeID, cancel) {
		cancel() // lost the collision; the surviving channel carries control
		return
	}
	m.serveControl(s, stream)
}

// acceptControl installs an inbound control channel (the peer dialed it)
// after its Hello has been validated by the server handler.
func (m *sessionManager) acceptControl(peerNodeID string, ch controlChannel, closeFn func()) bool {
	m.mu.Lock()
	s := m.sessions[peerNodeID]
	if s == nil {
		s = &peerSession{peerNodeID: peerNodeID}
		m.sessions[peerNodeID] = s
	}
	m.mu.Unlock()
	return m.adoptControl(s, ch, peerNodeID, closeFn)
}

// adoptControl applies the collision rule: the control channel dialed by
// the lexically lower node ID wins; the loser is closed.
// Returns whether ch is now the session's control channel.
func (m *sessionManager) adoptControl(s *peerSession, ch controlChannel, dialerID string, closeFn func()) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.control != nil {
		m.mu.Lock()
		m.collisions++
		m.mu.Unlock()
		if s.ctlOwner <= dialerID {
			m.log.Info("peering: control collision, keeping existing channel",
				"peer", s.peerNodeID, "kept_dialer", s.ctlOwner, "dropped_dialer", dialerID)
			return false
		}
		m.log.Info("peering: control collision, replacing channel",
			"peer", s.peerNodeID, "kept_dialer", dialerID, "dropped_dialer", s.ctlOwner)
		if s.ctlClose != nil {
			s.ctlClose()
		}
	}
	s.control = ch
	s.ctlOwner = dialerID
	s.ctlClose = closeFn
	return true
}

// serveControl pumps inbound control messages for the session until the
// channel breaks. Withdraw starts the peer's drain: all its routes leave
// the table immediately; in-flight invokes finish on their own.
func (m *sessionManager) serveControl(s *peerSession, ch controlChannel) {
	for {
		msg, err := ch.Recv()
		if err != nil {
			s.mu.Lock()
			if s.control == ch {
				s.control = nil
				s.ctlClose = nil
			}
			s.mu.Unlock()
			return
		}
		switch {
		case msg.GetWithdraw() != nil:
			m.log.Info("peering: peer withdrawing", "peer", s.peerNodeID,
				"drain_ms", msg.GetWithdraw().DrainDeadlineMs)
			s.mu.Lock()
			s.draining = true
			s.mu.Unlock()
			m.table.Withdraw(s.peerNodeID)
		case msg.GetUpdate() != nil:
			// Topology is authoritative via the registry; per-session
			// updates carry advisory load, currently unused for routing.
		}
	}
}

// withdrawAll announces this node's drain to every peer and removes
// nothing locally — the local server keeps finishing in-flight work within
// the drain deadline.
func (m *sessionManager) withdrawAll(drainDeadline time.Duration) {
	m.mu.Lock()
	sessions := make([]*peerSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.mu.Unlock()

	msg := &peeringv1.ControlMessage{Kind: &peeringv1.ControlMessage_Withdraw{
		Withdraw: &peeringv1.Withdraw{DrainDeadlineMs: uint64(drainDeadline.Milliseconds())},
	}}
	for _, s := range sessions {
		s.mu.Lock()
		ch := s.control
		s.mu.Unlock()
		if ch != nil {
			if err := ch.Send(msg); err != nil {
				m.log.Warn("peering: withdraw send failed", "peer", s.peerNodeID, "err", err)
			}
		}
	}
}

// close releases every peer connection.
func (m *sessionManager) close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sessions {
		s.mu.Lock()
		if s.ctlClose != nil {
			s.ctlClose()
		}
		if s.conn != nil {
			s.conn.Close() //nolint:errcheck // shutdown path
		}
		s.mu.Unlock()
	}
	m.sessions = map[string]*peerSession{}
}

// collisionCount reports resolved control-channel collisions (metrics).
func (m *sessionManager) collisionCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.collisions
}

func helloMessage(nodeID string) *peeringv1.ControlMessage {
	return &peeringv1.ControlMessage{Kind: &peeringv1.ControlMessage_Hello{
		Hello: &peeringv1.Hello{ProtocolVersion: protocolVersion, NodeId: nodeID},
	}}
}
