package peering

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"time"

	"google.golang.org/grpc/credentials"

	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/ports"
)

// Config assembles a peering runtime.
type Config struct {
	NodeID string
	// ListenAddr is the peering listener bind address (host:port).
	ListenAddr string
	// AdvertiseAddr is the address peers dial; defaults to ListenAddr.
	AdvertiseAddr string
	// DrainDeadline bounds the withdraw drain on shutdown. Defaults to 30s;
	// deployments must keep it within the platform's remaining termination
	// grace.
	DrainDeadline time.Duration
	Limits        Limits
	// TLS enables mutual TLS on both the listener and the dialer from file
	// paths. Zero value preserves today's plaintext, trusted-networks-only
	// behavior. Ignored when PeeringIdentity is set.
	TLS TLSFiles
	// PeeringIdentity is TLS's in-memory counterpart: a security domain's
	// badge resolves a peering certificate and CA into memory, never onto
	// disk, so a caller building Config from one has no files to name.
	// When set, it takes priority over TLS.
	PeeringIdentity *PeeringIdentity
}

// PeeringIdentity is the mutual-TLS material a peering certificate
// supplies: a trust anchor deliberately separate from the broker's own
// trust anchor, and this sidecar's own identity.
type PeeringIdentity struct {
	CA          *x509.CertPool
	Certificate tls.Certificate
}

// Peering is the assembled driver. Wire it in three moves, all at the
// composition root: pass Observer() to engine.NewEngine, wrap the engine
// with WrapEngine(engine, p.Router()), and call Start. Close withdraws,
// drains, and releases everything.
type Peering struct {
	log       *slog.Logger
	cfg       Config
	table     *routeTable
	sessions  *sessionManager
	server    *server
	announcer *announcer
	registry  ports.EndpointRegistry

	// serverCreds is nil for the plaintext path; built once in New from
	// cfg.TLS and used when the listener starts in Start.
	serverCreds credentials.TransportCredentials

	watch ports.Subscription
	lis   net.Listener
}

// New assembles the peering runtime around the NATS-backed endpoint
// registry. The engine is attached at Start — construction order at the
// composition root is New → engine (with Observer) → Start — because the
// engine needs the observer and the peering server needs the engine.
func New(cfg Config, registry ports.EndpointRegistry, log *slog.Logger) (*Peering, error) {
	if cfg.NodeID == "" {
		return nil, fmt.Errorf("peering: NodeID is required")
	}
	if cfg.ListenAddr == "" {
		return nil, fmt.Errorf("peering: ListenAddr is required")
	}
	if cfg.AdvertiseAddr == "" {
		cfg.AdvertiseAddr = cfg.ListenAddr
	}
	if cfg.DrainDeadline <= 0 {
		cfg.DrainDeadline = 30 * time.Second
	}

	var serverCreds credentials.TransportCredentials
	var identity *dialIdentity
	switch {
	case cfg.PeeringIdentity != nil:
		identity = &dialIdentity{cert: cfg.PeeringIdentity.Certificate, pool: cfg.PeeringIdentity.CA}
	case cfg.TLS != (TLSFiles{}):
		cert, pool, err := loadCertAndCA(cfg.TLS)
		if err != nil {
			return nil, fmt.Errorf("peering: %w", err)
		}
		identity = &dialIdentity{cert: cert, pool: pool}
	}
	if identity != nil {
		serverCreds = serverCredentials(identity.cert, identity.pool)
	}

	table := newRouteTable(log)
	return &Peering{
		log:         log,
		cfg:         cfg,
		table:       table,
		sessions:    newSessionManager(cfg.NodeID, table, identity, log),
		announcer:   newAnnouncer(registry, cfg.NodeID, cfg.AdvertiseAddr, log),
		registry:    registry,
		serverCreds: serverCreds,
	}, nil
}

// Router is the ports.PeerRouter for WrapEngine.
func (p *Peering) Router() ports.PeerRouter {
	return &router{log: p.log, table: p.table, sessions: p.sessions, newID: newIncarnationID}
}

// Observer is the ports.RegistrationObserver for engine.NewEngine.
func (p *Peering) Observer() ports.RegistrationObserver { return p.announcer }

// HasRoute reports whether a usable direct route to serviceName exists —
// an operational readiness probe; the invoke path uses the route table
// directly.
func (p *Peering) HasRoute(serviceName string) bool { return p.table.Has(serviceName) }

// Start opens the peering listener, serving inbound invokes through
// dispatcher (the engine), and begins following the registry: watch first,
// snapshot folded in by the same revision-ordered stream. Non-blocking; the
// listener serves on its own goroutine.
func (p *Peering) Start(ctx context.Context, dispatcher LocalDispatcher) error {
	p.server = newServer(dispatcher, p.sessions, p.cfg.Limits, p.serverCreds, p.log)

	watch, err := p.registry.Watch(ctx, p.table.Apply)
	if err != nil {
		return fmt.Errorf("peering: registry watch: %w", err)
	}
	p.watch = watch

	lis, err := net.Listen("tcp", p.cfg.ListenAddr)
	if err != nil {
		watch.Unsubscribe() //nolint:errcheck // unwinding a failed start
		return fmt.Errorf("peering: listen %s: %w", p.cfg.ListenAddr, err)
	}
	p.lis = lis
	if p.serverCreds != nil {
		p.log.Info("peering: listener up (mutual TLS required)",
			"addr", lis.Addr().String(), "node", p.cfg.NodeID)
	} else {
		p.log.Info("peering: listener up (unauthenticated — trusted networks only)",
			"addr", lis.Addr().String(), "node", p.cfg.NodeID)
	}

	go func() {
		if err := p.server.serve(lis); err != nil {
			p.log.Error("peering: server stopped", "err", err)
		}
	}()
	return nil
}

// Close executes the withdraw sequence: retract registry entries, announce
// withdraw to peers, finish in-flight invokes within the drain deadline,
// then release sessions and the listener.
func (p *Peering) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), p.cfg.DrainDeadline)
	defer cancel()

	p.announcer.retractAll(ctx)
	p.sessions.withdrawAll(p.cfg.DrainDeadline)
	if p.watch != nil {
		p.watch.Unsubscribe() //nolint:errcheck // shutdown path
	}
	if p.server != nil {
		p.server.drainAndStop(ctx)
	}
	p.sessions.close()
	return nil
}

// Stats exposes the observability counters.
type Stats struct {
	QuarantinedRoutes    int
	ControlCollisions    int
	ConnectionRejections int64
}

func (p *Peering) Stats() Stats {
	s := Stats{
		QuarantinedRoutes: p.table.QuarantinedRoutes(),
		ControlCollisions: p.sessions.collisionCount(),
	}
	if p.server != nil {
		s.ConnectionRejections = p.server.rejections.Load()
	}
	return s
}

// compile-time proof the engine satisfies the dispatcher contract.
var _ LocalDispatcher = (engine.Engine)(nil)
