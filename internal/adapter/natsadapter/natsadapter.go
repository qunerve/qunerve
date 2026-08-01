package natsadapter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/core/payload"
	"github.com/qunerve/qunerve/internal/natsnames"
	"github.com/qunerve/qunerve/internal/ports"
)

const (
	invokeSubjectPrefix = natsnames.InvokeSubjectPrefix
	eventSubjectPrefix  = natsnames.EventSubjectPrefix
	eventStreamName     = natsnames.EventStreamName
	eventStreamFilter   = natsnames.EventStreamFilter

	// metaHeaderPrefix namespaces Qunerve metadata inside NATS headers so it
	// can never collide with Nats-* transport headers.
	metaHeaderPrefix = "Qn-Meta-"

	// natsHeaderPreamble is the version line and trailing blank line that
	// wrap a serialized NATS header block. The server counts the whole
	// block against its maximum payload, so the wrapper is part of what a
	// metadata map costs.
	natsHeaderPreamble = "NATS/1.0\r\n" + "\r\n"
)

// Options configures the NATS connection's transport security. Every
// field is optional; a zero-value Options connects over plain TCP
// with no credentials — a test/local-development convenience, not a
// production path. Production configuration always comes from validated
// config (config.Validate) via compose.NewRuntime.
type Options struct {
	// CredentialsFile is this runtime's NATS .creds file (user JWT + NKey
	// seed). Empty disables NATS-level authentication.
	CredentialsFile string
	// ServerCAFile verifies the NATS server certificate. Empty disables TLS.
	ServerCAFile string
	// RequireClientAuth mirrors config's broker.tls.client_auth == "required":
	// the NATS deployment requires a client certificate (mTLS).
	RequireClientAuth bool
	ClientCertFile    string
	ClientKeyFile     string

	// CredentialsBytes, ServerCA, and ClientCertificate are the in-memory
	// counterparts of the fields above: a security domain's badge resolves
	// credentials and certificates into memory, never onto disk, so a
	// caller building Options from one has no file to name. When set,
	// these take priority over the file-path fields — the two forms are
	// never combined for a single field.
	CredentialsBytes  []byte
	ServerCA          *x509.CertPool
	ClientCertificate *tls.Certificate
}

// NatsAdapter implements ports.BrokerConnector. Create with NewNatsAdapter, then Connect.
type NatsAdapter struct {
	opts Options

	nc *nats.Conn
	js jetstream.JetStream
	kv jetstream.KeyValue

	// maxMessageBytes is the largest message the runtime will emit, armed
	// by WatchCompatibility once the payload policy is resolved. Zero means
	// unarmed, which disables the latch: the policy is not known yet, so
	// there is nothing a reconnect could be incompatible with.
	//
	// Both fields are read by the reconnect handler on a NATS-owned
	// goroutine while the engine reads incompatible on request goroutines,
	// so both are atomic rather than guarded by the adapter's ordinary
	// single-threaded startup assumptions.
	maxMessageBytes atomic.Int64
	incompatible    atomic.Bool
}

var (
	_ ports.BrokerConnector = (*NatsAdapter)(nil)
	_ payload.Transport     = (*NatsAdapter)(nil)
)

func NewNatsAdapter(opts Options) *NatsAdapter {
	return &NatsAdapter{opts: opts}
}

// tlsConfig builds the in-memory TLS configuration from o.ServerCA and
// o.ClientCertificate, or nil when neither is set — the signal dial uses
// to fall back to the file-path fields instead.
func tlsConfig(o Options) *tls.Config {
	if o.ServerCA == nil {
		return nil
	}
	cfg := &tls.Config{RootCAs: o.ServerCA, MinVersion: tls.VersionTLS12}
	if o.ClientCertificate != nil {
		cfg.Certificates = []tls.Certificate{*o.ClientCertificate}
	}
	return cfg
}

// dial builds the transport-level connection and JetStream client shared
// by Connect and ConnectRaw: option assembly (credentials, TLS,
// reconnection policy), nats.Connect, and jetstream.New. It resolves or
// creates nothing Qunerve-specific — that split starts one level up, in
// Connect versus ConnectRaw.
func dial(ctx context.Context, o Options, connectionString string) (*nats.Conn, jetstream.JetStream, error) {
	opts := []nats.Option{
		nats.MaxReconnects(-1),
	}
	if deadline, ok := ctx.Deadline(); ok {
		opts = append(opts, nats.Timeout(time.Until(deadline)))
	}
	switch {
	case len(o.CredentialsBytes) > 0:
		opts = append(opts, nats.UserCredentialBytes(o.CredentialsBytes))
	case o.CredentialsFile != "":
		opts = append(opts, nats.UserCredentials(o.CredentialsFile))
	}
	if tc := tlsConfig(o); tc != nil {
		opts = append(opts, nats.Secure(tc))
	} else if o.ServerCAFile != "" {
		opts = append(opts, nats.RootCAs(o.ServerCAFile))
		if o.RequireClientAuth {
			opts = append(opts, nats.ClientCert(o.ClientCertFile, o.ClientKeyFile))
		}
	}

	nc, err := nats.Connect(connectionString, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("connect to NATS: %w", err)
	}
	js, err := jetstream.New(nc)
	if err != nil {
		nc.Close()
		return nil, nil, fmt.Errorf("initialize JetStream: %w", err)
	}
	return nc, js, nil
}

// Connect dials the cluster and opens the already-provisioned
// QUNERVE_EVENTS stream and qunerve-state bucket for the runtime's own
// use. It does not create or update either — that is
// ProvisionEventStream/ProvisionStateBucket's job, called once by the
// broker bootstrap path (internal/broker.Bootstrap), never from here.
// A missing resource means the managed broker has
// not been bootstrapped yet, reported as an actionable error rather than
// silently created behind an under-provisioned deployment. Reconnection
// uses unlimited retries with backoff and never attempts a less secure
// connection than the one configured here (the same nats.Option set
// applies on every reconnect).
func (n *NatsAdapter) Connect(ctx context.Context, connectionString string) error {
	nc, js, err := dial(ctx, n.opts, connectionString)
	if err != nil {
		return err
	}

	if _, err := js.Stream(ctx, eventStreamName); err != nil {
		nc.Close()
		return fmt.Errorf("open %s stream: %w — start the managed broker first (`qunerve broker start`)", eventStreamName, err)
	}
	kv, err := openStateBucket(ctx, js)
	if err != nil {
		nc.Close()
		return err
	}

	n.nc = nc
	n.js = js
	n.kv = kv
	return nil
}

// ConnectRaw dials the cluster without opening, or requiring the
// existence of, any Qunerve resource. It is the one connection path that
// may run before those resources are provisioned — only
// internal/broker.Bootstrap uses it; every other caller uses Connect,
// which is what keeps the runtime from ever silently creating broker
// topology on an ordinary connect.
func (n *NatsAdapter) ConnectRaw(ctx context.Context, connectionString string) error {
	nc, js, err := dial(ctx, n.opts, connectionString)
	if err != nil {
		return err
	}
	n.nc = nc
	n.js = js
	return nil
}

// ProvisionEventStream creates the QUNERVE_EVENTS stream if absent, or
// verifies an existing one's config matches exactly — it never updates a
// stream that already exists with a different config, refusing instead
// (verifyOrCreateStream). It requires an operator/bootstrap credential
// with stream-management permissions and is called once per deployment by
// internal/broker.Bootstrap, not from ordinary runtime startup (Connect
// opens it instead, and never creates, updates, or verifies it).
func (n *NatsAdapter) ProvisionEventStream(ctx context.Context, opts ProvisionOptions) error {
	return verifyOrCreateStream(ctx, n.js, jetstream.StreamConfig{
		Name:     eventStreamName,
		Subjects: []string{eventStreamFilter},
		Storage:  opts.Storage,
		Replicas: opts.Replicas,
	})
}

// Connected reports whether the underlying NATS connection is currently
// healthy. This is an operational health signal — for the CLI's Status
// RPC — not a business-behavior concern — it must not be added to the
// engine's own interface, which stays broker-agnostic.
//
// A connection that has reconnected to a broker too small for the resolved
// payload policy is reported unhealthy: it can carry protocol traffic but
// not the runtime's own messages, which is not a state to report as
// healthy merely because the socket is up.
func (n *NatsAdapter) Connected() bool {
	return n.nc != nil && n.nc.IsConnected() && !n.BrokerIncompatible()
}

// MaxPayloadBytes reports the server's advertised maximum payload, received
// during connect. It reports 0 before Connect, which callers treat as
// "unknown" rather than "unlimited".
func (n *NatsAdapter) MaxPayloadBytes() int64 {
	if n.nc == nil {
		return 0
	}
	return n.nc.MaxPayload()
}

// MetadataOverhead reports what md costs inside a NATS message. The server
// counts serialized headers against its maximum payload alongside the data,
// and every metadata entry becomes one prefixed header, so the cost is
// per-entry framing plus the key and value — not the sum of their lengths.
func (n *NatsAdapter) MetadataOverhead(md map[string]string) int64 {
	if len(md) == 0 {
		return 0
	}
	// A header line is "Key: value\r\n"; the prefix is part of the key.
	const perEntryFraming = len(": ") + len("\r\n")
	total := int64(len(natsHeaderPreamble))
	for k, v := range md {
		total += int64(len(metaHeaderPrefix) + len(k) + len(v) + perEntryFraming)
	}
	return total
}

// BrokerIncompatible reports whether this connection has reached a broker
// that cannot carry the resolved payload policy.
//
// The server currently connected is evaluated on every call, not only when
// a reconnect fires. Reconnect notification is asynchronous: the callback is
// queued and runs later, and it observes whichever server the connection has
// by then, so relying on it alone would let a reconnect that lands on a
// too-small broker go unrecorded if another reconnect overtook the callback.
// Reading the live value costs a read lock on the connection, which is
// cheaper than being wrong about whether a message can be sent.
func (n *NatsAdapter) BrokerIncompatible() bool {
	n.checkCompatibility()
	return n.incompatible.Load()
}

// WatchCompatibility arms the incompatibility check against maxMessageBytes,
// the largest message the runtime will emit under its resolved policy.
//
// The reconnect handler is registered as well as evaluating on demand, so a
// shortfall is usually recorded when it appears rather than when something
// next looks. It is a promptness measure, not a guarantee: the callback
// reads whichever server the connection holds by the time it runs, so a
// broker that is reconnected away from before the callback executes can go
// unrecorded. What is guaranteed is narrower and sufficient — every read
// evaluates the server actually connected at that moment, so no message is
// sent believing a limit the current broker will not honor.
func (n *NatsAdapter) WatchCompatibility(maxMessageBytes int64) {
	n.maxMessageBytes.Store(maxMessageBytes)
	if n.nc != nil {
		n.nc.SetReconnectHandler(func(*nats.Conn) { n.checkCompatibility() })
	}
	n.checkCompatibility()
}

// checkCompatibility latches when the connected server cannot carry the
// largest message the runtime will emit. It never un-latches: a broker that
// advertised too little has shown the deployment to be misconfigured, and a
// later reconnect onto an adequate server would otherwise erase the only
// evidence of it. Recovery is a restart, which re-resolves the policy
// against whatever broker is then reachable.
//
// An unarmed check and an unknown advertised maximum are both no-ops: before
// the policy is resolved there is nothing to be incompatible with, and a
// connection that has not completed its handshake has not yet said.
func (n *NatsAdapter) checkCompatibility() {
	limit := n.maxMessageBytes.Load()
	if limit == 0 {
		return
	}
	if advertised := n.MaxPayloadBytes(); advertised > 0 && advertised < limit {
		n.incompatible.Store(true)
	}
}

func (n *NatsAdapter) Close() error {
	if n.nc != nil {
		n.nc.Drain() //nolint:errcheck // best-effort flush before close
		n.nc.Close()
	}
	return nil
}

// Publish writes an event into the QUNERVE_EVENTS stream and stamps the
// JetStream sequence number into msg.ID.
func (n *NatsAdapter) Publish(ctx context.Context, topic string, msg *ports.BrokerMessage) error {
	m := &nats.Msg{
		Subject: eventSubjectPrefix + topic,
		Data:    msg.Payload,
		Header:  toHeader(msg.Metadata),
	}
	ack, err := n.js.PublishMsg(ctx, m)
	if err != nil {
		return transportErr("publish to "+m.Subject, err)
	}
	msg.ID = fmt.Sprintf("%d", ack.Sequence)
	return nil
}

// Subscribe consumes events for a topic. A non-empty queueGroup creates a
// durable consumer shared by all members (load-balanced workers); an empty
// queueGroup creates an ephemeral consumer that receives every event.
// Messages are acknowledged only when handler returns nil (at-least-once);
// on error the message is redelivered after the ack wait.
func (n *NatsAdapter) Subscribe(ctx context.Context, topic string, queueGroup string, handler func(*ports.BrokerMessage) error) (ports.Subscription, error) {
	cfg := jetstream.ConsumerConfig{
		FilterSubject: eventSubjectPrefix + topic,
		AckPolicy:     jetstream.AckExplicitPolicy,
	}
	if queueGroup != "" {
		cfg.Durable = consumerName(queueGroup, topic)
	}

	cons, err := n.js.CreateOrUpdateConsumer(ctx, eventStreamName, cfg)
	if err != nil {
		return nil, fmt.Errorf("create consumer for topic %q: %w", topic, err)
	}

	cc, err := cons.Consume(func(m jetstream.Msg) {
		bm := &ports.BrokerMessage{
			Topic:    strings.TrimPrefix(m.Subject(), eventSubjectPrefix),
			Payload:  m.Data(),
			Metadata: fromHeader(m.Headers()),
		}
		if md, err := m.Metadata(); err == nil {
			bm.ID = fmt.Sprintf("%d", md.Sequence.Stream)
		}
		if handler(bm) == nil {
			m.Ack() //nolint:errcheck // failed ack ⇒ redelivery, which is the contract
		}
	})
	if err != nil {
		return nil, fmt.Errorf("consume topic %q: %w", topic, err)
	}
	return subscription{stop: cc.Stop}, nil
}

// Request performs a core NATS request-reply on the service's invocation
// subject — deliberately not JetStream: persistence buys nothing for a
// synchronous call whose caller is blocked waiting.
func (n *NatsAdapter) Request(ctx context.Context, topic string, msg *ports.BrokerMessage) (*ports.BrokerMessage, error) {
	m := &nats.Msg{
		Subject: invokeSubjectPrefix + topic,
		Data:    msg.Payload,
		Header:  toHeader(msg.Metadata),
	}
	reply, err := n.nc.RequestMsgWithContext(ctx, m)
	if errors.Is(err, nats.ErrNoResponders) {
		return nil, ports.ErrNoResponder
	}
	if err != nil {
		return nil, transportErr("request to "+m.Subject, err)
	}
	return &ports.BrokerMessage{
		Topic:    topic,
		Payload:  reply.Data,
		Metadata: fromHeader(reply.Header),
	}, nil
}

// Respond queue-subscribes on the service's invocation subject; the handler's
// reply is published to the caller's reply inbox. A handler error suppresses
// the reply entirely (infrastructure failure — the caller times out);
// application-level errors travel inside reply metadata, owned by the engine.
func (n *NatsAdapter) Respond(ctx context.Context, topic string, queueGroup string, handler func(*ports.BrokerMessage) (*ports.BrokerMessage, error)) (ports.Subscription, error) {
	sub, err := n.nc.QueueSubscribe(invokeSubjectPrefix+topic, queueGroup, func(m *nats.Msg) {
		reply, err := handler(&ports.BrokerMessage{
			Topic:    topic,
			Payload:  m.Data,
			Metadata: fromHeader(m.Header),
		})
		if err != nil || m.Reply == "" {
			return
		}
		n.nc.PublishMsg(&nats.Msg{ //nolint:errcheck // caller times out and retries
			Subject: m.Reply,
			Data:    reply.Payload,
			Header:  toHeader(reply.Metadata),
		})
	})
	if err != nil {
		return nil, fmt.Errorf("respond on service %q: %w", topic, err)
	}
	// Flush so the subscription interest is registered server-side before we
	// report the service as invocable — callers must not race registration
	// into a spurious no-responders.
	flushCtx := ctx
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		flushCtx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	if err := n.nc.FlushWithContext(flushCtx); err != nil {
		sub.Unsubscribe() //nolint:errcheck
		return nil, transportErr("flush registration for "+topic, err)
	}
	return subscription{stop: func() { sub.Unsubscribe() }}, nil //nolint:errcheck
}

type subscription struct {
	stop func()
}

func (s subscription) Unsubscribe() error {
	s.stop()
	return nil
}

// consumerName derives a valid durable consumer name (no dots, spaces, etc.)
// from the queue group and topic, keeping distinct topics on distinct
// consumers.
func consumerName(queueGroup, topic string) string {
	sanitize := func(s string) string {
		return strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
				return r
			default:
				return '_'
			}
		}, s)
	}
	return "qg_" + sanitize(queueGroup) + "_" + sanitize(topic)
}

// transportErr classifies a transport-level failure: context errors pass
// through untouched (they map to DeadlineExceeded/Cancelled at the adapter);
// everything else is a broker-path failure (Unavailable).
func transportErr(op string, err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return err
	}
	return fmt.Errorf("%s: %w: %v", op, ports.ErrBrokerUnavailable, err)
}

func toHeader(meta map[string]string) nats.Header {
	if len(meta) == 0 {
		return nil
	}
	h := nats.Header{}
	for k, v := range meta {
		h.Set(metaHeaderPrefix+k, v)
	}
	return h
}

// fromHeader recovers Qunerve metadata from NATS headers. Header keys are
// canonicalized in transit, so metadata keys are normalized to lowercase on
// receipt. Metadata keys are case-insensitive across both the gRPC and NATS
// boundaries.
func fromHeader(h nats.Header) map[string]string {
	var meta map[string]string
	for k, v := range h {
		if name, ok := strings.CutPrefix(k, metaHeaderPrefix); ok && len(v) > 0 {
			if meta == nil {
				meta = map[string]string{}
			}
			meta[strings.ToLower(name)] = v[0]
		}
	}
	return meta
}
