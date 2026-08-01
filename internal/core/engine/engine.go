package engine

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/qunerve/qunerve/internal/ports"
)

// ErrInvalidArgument signals a malformed request — empty topic, key, or
// service name. The adapter maps it to gRPC InvalidArgument.
var ErrInvalidArgument = errors.New("invalid argument")

// HandlerError carries a callee handler failure back to the caller. The
// adapter maps it to gRPC Unknown.
type HandlerError struct {
	Message string
}

func (e *HandlerError) Error() string { return e.Message }

// service_name must match [a-z0-9-]+ so invocation subjects stay unambiguous;
// topics may additionally use '.' as a segment separator.
var (
	serviceNameRe = regexp.MustCompile(`^[a-z0-9-]+$`)
	topicRe       = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)*$`)
)

// "qunerve" is a reserved name: an application may not register a service by
// that name or use it as a topic's first segment. The wire prefixing
// already sandboxes apps inside qunerve.invoke./qunerve.events. — this guard
// only prevents names that would read as runtime-owned in wildcard
// subscriptions, ACL audits, and operator tooling.
const reservedName = "qunerve"

// ValidServiceName is exported so other packages that need to validate a
// service name against the exact grammar Register enforces — the
// invocation-block key parser, for one — have one canonical definition to
// call instead of duplicating this regex.
func ValidServiceName(name string) error {
	if !serviceNameRe.MatchString(name) {
		return fmt.Errorf("%w: service name %q must match [a-z0-9-]+", ErrInvalidArgument, name)
	}
	if name == reservedName {
		return fmt.Errorf("%w: service name %q is reserved for the runtime", ErrInvalidArgument, name)
	}
	return nil
}

func validTopic(topic string) error {
	if !topicRe.MatchString(topic) {
		return fmt.Errorf("%w: topic %q must be dot-separated [a-z0-9-] segments", ErrInvalidArgument, topic)
	}
	if topic == reservedName || strings.HasPrefix(topic, reservedName+".") {
		return fmt.Errorf("%w: topic %q uses the reserved first segment %q", ErrInvalidArgument, topic, reservedName)
	}
	return nil
}

// Engine is the driving port grpcadapter depends on — the domain-level
// contract the core fulfills, independent of any transport. The concrete
// implementation is unexported; callers only ever see this interface,
// obtained via NewEngine.
type Engine interface {
	Invoke(ctx context.Context, serviceName, method string, payload []byte, metadata map[string]string) ([]byte, map[string]string, error)
	// DispatchLocal delivers a request to a service registered in this
	// process, bypassing the broker. It is the transport-neutral delivery
	// path shared by the broker responder and the peering server. Returns
	// ports.ErrNoResponder when no local instance is registered.
	//
	// peer is what the delivering transport established about the call on
	// its own — a verified peer certificate and the invocation that peer
	// names — or nil for a source that establishes nothing.
	DispatchLocal(ctx context.Context, serviceName, method string, payload []byte, metadata map[string]string, peer *PeerCall) ([]byte, map[string]string, error)
	Register(ctx context.Context, serviceName string) (*ServeSession, error)
	Publish(ctx context.Context, topic string, payload []byte, metadata map[string]string) (string, error)
	Subscribe(ctx context.Context, topic, consumerGroup string, deliver func(Event) error) (ports.Subscription, error)
	GetState(ctx context.Context, key string) ([]byte, int64, error)
	SetState(ctx context.Context, key string, value []byte, expectedVersion int64) (int64, error)
	DeleteState(ctx context.Context, key string) error
}

// engineImpl executes Qunerve runtime semantics against abstract ports.
type engineImpl struct {
	broker   ports.BrokerConnector
	state    ports.StateStore
	local    localRegistry
	observer ports.RegistrationObserver
	gate     AdmissionGate
	// maxReplyBytes bounds an application's invocation result. Zero leaves
	// results unbounded, which is the shape a caller that has resolved no
	// payload policy gets.
	maxReplyBytes int64
	// callerVerifier checks inbound caller assertions; nil performs no
	// verification. callerRequired refuses an inbound call that carries no
	// assertion at all.
	callerVerifier CallerVerifier
	callerRequired bool
}

// Option configures optional engine collaborators.
type Option func(*engineImpl)

// WithMaxReplyBytes bounds the payload an application may return from a
// registered service. It is set here rather than in the outer size-checking
// decorator because a reply leaves through a ServeSession, not through
// Invoke, and so never passes that decorator.
func WithMaxReplyBytes(n int64) Option {
	return func(e *engineImpl) { e.maxReplyBytes = n }
}

// WithRegistrationObserver notifies obs on every service registration and
// deregistration in this process. The peering announcer uses it to mirror
// local registrations into the endpoint registry.
func WithRegistrationObserver(obs ports.RegistrationObserver) Option {
	return func(e *engineImpl) { e.observer = obs }
}

func NewEngine(broker ports.BrokerConnector, state ports.StateStore, opts ...Option) Engine {
	e := &engineImpl{broker: broker, state: state, local: newLocalRegistry()}
	for _, opt := range opts {
		opt(e)
	}
	return e
}
