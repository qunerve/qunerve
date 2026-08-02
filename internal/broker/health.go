package broker

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	brokerv1 "github.com/qunerve/qunerve/api/broker/v1"
	"github.com/qunerve/qunerve/internal/auth/layout"
)

// Identity is the plain-Go mirror of the fields every control-socket
// request and response must carry: the registered service kind, PID,
// launch identifier, configuration digest, and deployment security
// identity. HealthServer stores this rather than a *brokerv1.Identity
// directly — the generated protobuf message embeds
// protoimpl.MessageState, which must never be copied by value, and every
// RPC response here needs its own fresh copy.
type Identity struct {
	ServiceKind                string
	PID                        int32
	LaunchIdentifier           string
	ConfigDigest               string
	DeploymentSecurityIdentity string
}

func (id Identity) proto() *brokerv1.Identity {
	return &brokerv1.Identity{
		ServiceKind:                id.ServiceKind,
		Pid:                        id.PID,
		LaunchIdentifier:           id.LaunchIdentifier,
		ConfigDigest:               id.ConfigDigest,
		DeploymentSecurityIdentity: id.DeploymentSecurityIdentity,
	}
}

// matches reports whether other — a caller-supplied *brokerv1.Identity —
// names exactly this identity. A nil other never matches.
func (id Identity) matches(other *brokerv1.Identity) bool {
	if other == nil {
		return false
	}
	return other.ServiceKind == id.ServiceKind &&
		other.Pid == id.PID &&
		other.LaunchIdentifier == id.LaunchIdentifier &&
		other.ConfigDigest == id.ConfigDigest &&
		other.DeploymentSecurityIdentity == id.DeploymentSecurityIdentity
}

// HealthState is the mutable readiness snapshot: process, NATS,
// JetStream, and resource bootstrap, each independently observable so
// `broker status` never infers overall readiness from listener
// readiness alone.
type HealthState struct {
	Process   brokerv1.ProcessState
	NATS      brokerv1.NATSState
	JetStream brokerv1.JetStreamState
	Resources brokerv1.ResourcesState
}

// HealthServer is the owner-only versioned control socket the broker
// child exposes: handshake, status, resource-state transition, and
// shutdown. It carries — but does not itself derive — the launch
// identifier, configuration digest, and deployment security identity
// cliprocess's typed broker registration assigns; every request must
// present exactly this Identity back, and every response echoes it, so a
// caller can never read or mutate a launch other than the one it
// recorded starting. HealthServer has no notion of PID-reuse safety of
// its own — it answers for whichever process currently holds its socket
// path, and this identity comparison (not the filesystem alone) is what
// a stale caller's mismatched request is refused by.
type HealthServer struct {
	brokerv1.UnimplementedBrokerControlServer

	identity   Identity
	socketPath string
	grpcServer *grpc.Server

	mu    sync.Mutex
	state HealthState

	shutdownRequested chan struct{}
	shutdownOnce      sync.Once

	// resourcesSettled receives the terminal Resources value
	// (READY or FAILED) the first time SetResourcesState transitions into
	// one, so RunChild's own resource-bootstrap wait can select on it
	// instead of polling State().
	resourcesSettled     chan brokerv1.ResourcesState
	resourcesSettledOnce sync.Once
}

// NewHealthServer constructs a HealthServer that will answer at
// socketPath, carrying identity as the fixed value every request must
// match and every response echoes. The initial state is process: stopped
// and everything else unavailable/pending — Start, and the setters
// below, are what a caller (RunChild) uses to reflect what it actually
// observes as startup proceeds.
func NewHealthServer(socketPath string, identity Identity) *HealthServer {
	h := &HealthServer{
		identity:   identity,
		socketPath: socketPath,
		state: HealthState{
			Process:   brokerv1.ProcessState_PROCESS_STATE_STOPPED,
			NATS:      brokerv1.NATSState_NATS_STATE_STARTING,
			JetStream: brokerv1.JetStreamState_JETSTREAM_STATE_UNAVAILABLE,
			Resources: brokerv1.ResourcesState_RESOURCES_STATE_PENDING,
		},
		shutdownRequested: make(chan struct{}),
		resourcesSettled:  make(chan brokerv1.ResourcesState, 1),
	}
	srv := grpc.NewServer()
	brokerv1.RegisterBrokerControlServer(srv, h)
	h.grpcServer = srv
	return h
}

// Listen binds the owner-only Unix socket at socketPath and returns it,
// without serving yet. Split out from Start/Serve so a caller that runs
// serving in a background goroutine (RunChild, most notably) can still
// learn about a bind failure synchronously, on the calling goroutine,
// rather than only after racing a background goroutine's error channel.
func (h *HealthServer) Listen() (net.Listener, error) {
	dir := filepath.Dir(h.socketPath)
	// The control socket's parent directory is not guaranteed to exist —
	// mirrors internal/adapter/ipc.SidecarServer.Start's own reasoning for the
	// same MkdirAll, for the same reason: nothing earlier in the child's
	// startup path is guaranteed to have created it first. MkdirAll's own
	// mode argument only applies when it actually creates the directory;
	// an already-existing directory (left behind with looser permissions
	// by something else entirely) is not tightened by MkdirAll alone, so
	// Chmod runs unconditionally afterward regardless of which case this
	// was.
	if err := os.MkdirAll(dir, layout.DirMode); err != nil {
		return nil, fmt.Errorf("create control socket directory: %w", err)
	}
	if err := os.Chmod(dir, layout.DirMode); err != nil {
		return nil, fmt.Errorf("restrict control socket directory: %w", err)
	}
	if err := os.Remove(h.socketPath); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("remove stale control socket: %w", err)
	}
	listener, err := net.Listen("unix", h.socketPath)
	if err != nil {
		return nil, fmt.Errorf("bind control socket: %w", err)
	}
	// Owner-only: the filesystem boundary is the first line of defense
	// for this socket, with the Identity check on every RPC as the
	// second.
	if err := os.Chmod(h.socketPath, layout.DirMode); err != nil {
		listener.Close()
		return nil, fmt.Errorf("chmod control socket: %w", err)
	}
	return listener, nil
}

// Serve blocks, answering gRPC requests on listener until Close is
// called.
func (h *HealthServer) Serve(listener net.Listener) error {
	return h.grpcServer.Serve(listener)
}

// Start is Listen followed by Serve, for a caller that has no reason to
// observe binding and serving as two separate steps. It blocks; callers
// run it in its own goroutine.
func (h *HealthServer) Start() error {
	listener, err := h.Listen()
	if err != nil {
		return err
	}
	return h.Serve(listener)
}

// Close gracefully stops serving and removes the socket file. Safe to
// call even if Start never successfully bound (GracefulStop on a
// never-served grpc.Server is a no-op; the socket file may simply not be
// there for os.Remove to find, which is not reported as an error here).
func (h *HealthServer) Close() {
	h.grpcServer.GracefulStop()
	os.Remove(h.socketPath) //nolint:errcheck // best-effort cleanup
}

// ShutdownRequested returns a channel that closes the first time the
// Shutdown RPC is received (and passes the identity check). RunChild
// selects on this alongside its own OS-signal channel and Service's
// Fatal channel, treating a receive from it the same way it treats an
// operator's termination signal.
func (h *HealthServer) ShutdownRequested() <-chan struct{} {
	return h.shutdownRequested
}

// ResourcesSettled returns a channel that receives once, the first time
// SetResourcesState (after passing the identity check) transitions
// Resources into a terminal state — READY or FAILED. RunChild's own
// resource-bootstrap wait selects on this, bounded by the same startup
// deadline NATS/JetStream readiness shares, rather than waiting on
// resource bootstrap indefinitely.
func (h *HealthServer) ResourcesSettled() <-chan brokerv1.ResourcesState {
	return h.resourcesSettled
}

// SetProcess, SetNATS, and SetJetStream update the fields RunChild itself
// can observe directly — its own process lifetime, Service's readiness,
// and the effective configuration's jetstream setting. They are plain
// in-process setters, not RPCs: nothing outside this child ever has a
// legitimate reason to assert what state the child's own embedded server
// is in.
func (h *HealthServer) SetProcess(s brokerv1.ProcessState) {
	h.mu.Lock()
	h.state.Process = s
	h.mu.Unlock()
}

func (h *HealthServer) SetNATS(s brokerv1.NATSState) {
	h.mu.Lock()
	h.state.NATS = s
	h.mu.Unlock()
}

func (h *HealthServer) SetJetStream(s brokerv1.JetStreamState) {
	h.mu.Lock()
	h.state.JetStream = s
	h.mu.Unlock()
}

// State returns a snapshot of the current readiness state.
func (h *HealthServer) State() HealthState {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.state
}

// checkIdentity rejects a request whose Identity does not name exactly
// this launch. Every RPC below calls this first, before reading or
// mutating any state — including Handshake, whose entire purpose is
// this comparison, so it must actually enforce it rather than leave the
// check to the caller.
func checkIdentity(want Identity, got *brokerv1.Identity) error {
	if !want.matches(got) {
		return status.Error(codes.FailedPrecondition, "request identity does not match this launch")
	}
	return nil
}

// Handshake implements brokerv1.BrokerControlServer.
func (h *HealthServer) Handshake(_ context.Context, req *brokerv1.HandshakeRequest) (*brokerv1.HandshakeResponse, error) {
	if err := checkIdentity(h.identity, req.GetIdentity()); err != nil {
		return nil, err
	}
	return &brokerv1.HandshakeResponse{Identity: h.identity.proto()}, nil
}

// Status implements brokerv1.BrokerControlServer.
func (h *HealthServer) Status(_ context.Context, req *brokerv1.StatusRequest) (*brokerv1.StatusResponse, error) {
	if err := checkIdentity(h.identity, req.GetIdentity()); err != nil {
		return nil, err
	}
	h.mu.Lock()
	s := h.state
	h.mu.Unlock()
	return &brokerv1.StatusResponse{
		Identity:  h.identity.proto(),
		Process:   s.Process,
		Nats:      s.NATS,
		Jetstream: s.JetStream,
		Resources: s.Resources,
	}, nil
}

// SetResourcesState implements brokerv1.BrokerControlServer. It only
// records the transition the caller reports; it never itself verifies or
// provisions anything — that is internal/broker/bootstrap.go's
// responsibility, run by the parent CLI before it ever calls this.
// req.Resources must be one of the three real
// states (pending, ready, failed); the zero-value "unspecified" and any
// value outside the known enum are both refused, rather than silently
// stored and later misreported by Status or waited on forever by
// RunChild's own resources-settled wait.
//
// READY and FAILED are terminal: once the state has settled into either
// one, this rejects any further call reporting a different value —
// PENDING → READY → PENDING or FAILED → READY would otherwise let a
// racing or buggy caller silently resurrect a resources state `broker
// status`/RunChild's own resources-settled wait already treated as
// final. A repeat call reporting the same terminal value it already
// settled into is a harmless no-op, not an error, since retrying an
// already-successful report is a normal caller pattern.
func (h *HealthServer) SetResourcesState(_ context.Context, req *brokerv1.SetResourcesStateRequest) (*brokerv1.SetResourcesStateResponse, error) {
	if err := checkIdentity(h.identity, req.GetIdentity()); err != nil {
		return nil, err
	}
	switch req.Resources {
	case brokerv1.ResourcesState_RESOURCES_STATE_PENDING,
		brokerv1.ResourcesState_RESOURCES_STATE_READY,
		brokerv1.ResourcesState_RESOURCES_STATE_FAILED:
	default:
		return nil, status.Errorf(codes.InvalidArgument, "unknown resources state %v", req.Resources)
	}

	h.mu.Lock()
	current := h.state.Resources
	if isTerminalResourcesState(current) && req.Resources != current {
		h.mu.Unlock()
		return nil, status.Errorf(codes.FailedPrecondition,
			"resources state already settled to %v; refusing transition to %v", current, req.Resources)
	}
	h.state.Resources = req.Resources
	h.mu.Unlock()

	if req.Resources == brokerv1.ResourcesState_RESOURCES_STATE_READY ||
		req.Resources == brokerv1.ResourcesState_RESOURCES_STATE_FAILED {
		h.resourcesSettledOnce.Do(func() { h.resourcesSettled <- req.Resources })
	}

	return &brokerv1.SetResourcesStateResponse{Identity: h.identity.proto(), Resources: req.Resources}, nil
}

func isTerminalResourcesState(s brokerv1.ResourcesState) bool {
	return s == brokerv1.ResourcesState_RESOURCES_STATE_READY || s == brokerv1.ResourcesState_RESOURCES_STATE_FAILED
}

// Shutdown implements brokerv1.BrokerControlServer. It only signals
// ShutdownRequested — exactly once, regardless of how many Shutdown
// calls arrive — and returns immediately; it does not itself stop the
// embedded server or wait for the process to exit.
func (h *HealthServer) Shutdown(_ context.Context, req *brokerv1.ShutdownRequest) (*brokerv1.ShutdownResponse, error) {
	if err := checkIdentity(h.identity, req.GetIdentity()); err != nil {
		return nil, err
	}
	h.shutdownOnce.Do(func() { close(h.shutdownRequested) })
	return &brokerv1.ShutdownResponse{Identity: h.identity.proto()}, nil
}

// DialControlSocket opens a gRPC connection to a broker's control socket
// at socketPath. The caller wraps it with brokerv1.NewBrokerControlClient
// and is responsible for closing the returned connection.
func DialControlSocket(socketPath string) (*grpc.ClientConn, error) {
	return grpc.NewClient("unix://"+socketPath, grpc.WithTransportCredentials(insecure.NewCredentials()))
}
