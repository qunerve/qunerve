package natsadapter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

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
}

var _ ports.BrokerConnector = (*NatsAdapter)(nil)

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
func (n *NatsAdapter) Connected() bool {
	return n.nc != nil && n.nc.IsConnected()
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
