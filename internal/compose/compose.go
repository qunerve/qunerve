package compose

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/qunerve/qunerve/internal/adapter/natsadapter"
	"github.com/qunerve/qunerve/internal/core/control"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/core/invocationblock"
	"github.com/qunerve/qunerve/internal/core/payload"
	"github.com/qunerve/qunerve/internal/peering"
	"github.com/qunerve/qunerve/internal/project"
	"github.com/qunerve/qunerve/internal/tracing"
)

// NewRuntime connects the broker, initializes tracing when enabled, and
// wires the engine. cfg contains every credential and trust artifact already
// resolved into memory, or no security material when security is disabled;
// this function never reopens a security-material path. id names the
// telemetry emitter — the daemon passes its node identity, the embedded
// adapter passes the application's Info. On error, anything partially
// constructed has been released.
func NewRuntime(ctx context.Context, cfg *project.RuntimeConfig, id tracing.Identity, opts ...Option) (*Runtime, error) {
	var ro runtimeOptions
	withInvocationBlock()(&ro)
	for _, opt := range opts {
		opt(&ro)
	}

	broker := natsadapter.NewNatsAdapter(natsadapter.Options{
		CredentialsBytes:  cfg.NATSCredentials,
		ServerCA:          cfg.ServerCA,
		ClientCertificate: cfg.ClientCertificate,
	})
	connectCtx, cancel := context.WithTimeout(ctx,
		time.Duration(cfg.ConnectionTimeoutMs)*time.Millisecond)
	defer cancel()
	if err := broker.Connect(connectCtx, cfg.BrokerURL); err != nil {
		return nil, fmt.Errorf("broker connection failed: %w", err)
	}

	tr := tracing.Disabled()
	if cfg.Tracing.Enabled {
		var err error
		if tr, err = tracing.Init(ctx, cfg.Tracing.OTLPEndpoint, id); err != nil {
			broker.Close() //nolint:errcheck // unwinding a failed build
			return nil, fmt.Errorf("tracing setup failed: %w", err)
		}
	}

	// The payload policy is resolved here, once, because only a connected
	// broker can state the maximum that actually applies: broker.url may
	// name a broker this deployment never generated configuration for. The
	// result is fixed for the process lifetime — it sizes transports that
	// are constructed once, and it is published to applications as a stable
	// figure — so a reconnect latches an incompatibility rather than
	// re-resolving.
	policy, err := resolvePolicy(cfg, broker.MaxPayloadBytes(), slog.Default())
	if err != nil {
		broker.Close()   //nolint:errcheck // unwinding a failed build
		tr.Shutdown(ctx) //nolint:errcheck // unwinding a failed build
		return nil, err
	}
	broker.WatchCompatibility(policy.MaxMessageBytes())

	rt := &Runtime{Tracing: tr, InstanceID: id.InstanceID, broker: broker, policy: policy}

	// The control store is opened and the reconciler started before the
	// engine is built, so the resulting admission gate can be installed at
	// construction time rather than patched in after. This activation is
	// unconditional — there is no config path that skips it — and Start(ctx)
	// blocks here, so a runtime that fails to reach a working control plane
	// never starts serving unenforced. One clock is constructed and shared
	// across the reconciler, the guard, and the monitor so none of them can
	// disagree about "now".
	kv, err := broker.OpenControlStore(ctx)
	if err != nil {
		rt.unwind()
		return nil, fmt.Errorf("control store open failed: %w", err)
	}
	clock := control.NewRealClock()
	monitor := control.NewFreshnessMonitor(InvocationBlockMaxDisconnected, clock)
	guard := control.NewFreshnessGuard(ro.controlPolicy, InvocationBlockMaxDisconnected, clock)
	reconciler := control.NewReconciler(control.NewStore(natsadapter.NewControlStore(kv)), ro.controlKeyOrPrefix, ro.controlResolver,
		invocationblock.DefaultRetryConfig,
		broker.Connected, control.NewStatusReporter(natsadapter.NewStatusPublisher(broker.JetStream()), id.NodeID, id.InstanceID),
		clock, monitor, slog.Default())
	// Assigned before Start is even attempted, not after it succeeds:
	// Start launches the status-report worker unconditionally, before
	// its first watch attempt, so a startup failure still needs
	// unwind's Close call to reach it — otherwise that worker leaks
	// for the life of the process in a caller (e.g. the embedded SDK)
	// that survives a failed NewRuntime.
	rt.reconciler = reconciler
	if err := reconciler.Start(ctx); err != nil {
		rt.unwind()
		return nil, fmt.Errorf("control plane startup failed: %w", err)
	}
	gate := &controlGateAdapter{reconciler: reconciler, policy: guard, log: slog.Default()}

	engineOpts := []engine.Option{
		engine.WithAdmissionGate(gate),
		// A reply leaves through a ServeSession rather than through Invoke,
		// so the outer size decorator never sees it; the engine bounds it.
		engine.WithMaxReplyBytes(policy.MaxPayloadBytes),
	}

	// Caller identity is resolved before the engine is built, for the reason
	// the admission gate is: verification is installed at construction rather
	// than patched in, so no invocation is ever served unverified. A runtime
	// whose deployment issues no identities has neither signer nor verifier
	// and delivers every caller unverified, which is the behavior a
	// deployment without a security domain already has.
	signer, verifier, err := resolveCallerIdentity(cfg)
	if err != nil {
		rt.unwind()
		return nil, err
	}
	if verifier != nil {
		engineOpts = append(engineOpts, engine.WithCallerVerification(verifier, cfg.RequireCallerIdentity))
	} else if cfg.RequireCallerIdentity {
		rt.unwind()
		return nil, fmt.Errorf("caller identity is required but this deployment issues no identities")
	} else {
		// Said once, at startup, rather than per call: every invocation this
		// runtime makes will arrive unattributable, and an operator reading
		// verified = false at a callee has no other way to learn the cause is
		// here.
		slog.Default().Warn("caller identity unavailable: this deployment issues no identities, " +
			"so outbound invocations carry no assertion and inbound callers are delivered unverified")
	}

	// Direct peering is composed here so the daemon and the embedded
	// client inherit it identically. The engine observer mirrors
	// registrations into the registry; the router decorator layers direct
	// routing over Invoke; broker subject routing remains the fallback.
	if !cfg.Peering.Enabled {
		rt.Engine = engine.NewEngine(broker, broker.StateStore(), engineOpts...)
		rt.Engine = signCalls(rt.Engine, signer)
		rt.Engine = control.WrapEngine(rt.Engine, gate)
		rt.Engine = payload.WrapEngine(rt.Engine, policy, broker)
		return rt, nil
	}

	registry, err := broker.EndpointRegistry(ctx)
	if err != nil {
		rt.unwind()
		return nil, fmt.Errorf("peering registry setup failed: %w", err)
	}
	peeringCfg := peering.Config{
		NodeID:        cfg.NodeID,
		ListenAddr:    cfg.Peering.ListenAddr,
		AdvertiseAddr: cfg.Peering.AdvertiseAddr,
		DrainDeadline: time.Duration(cfg.Peering.DrainDeadlineMs) * time.Millisecond,
		Limits: peering.Limits{
			MaxConnections:    cfg.Peering.MaxConnections,
			MaxStreamsPerPeer: cfg.Peering.MaxStreamsPerPeer,
			MaxMessageBytes:   cfg.Peering.MaxMessageBytes,
		},
	}
	if cfg.Peering.TLS != nil {
		peeringCfg.PeeringIdentity = &peering.PeeringIdentity{
			CA:          cfg.Peering.TLS.CA,
			Certificate: cfg.Peering.TLS.Certificate,
		}
	}
	p, err := peering.New(peeringCfg, registry, slog.Default())
	if err != nil {
		rt.unwind()
		return nil, fmt.Errorf("peering setup failed: %w", err)
	}
	// Construction order per peering.New: the engine carries the observer,
	// the peering server dispatches into that same engine.
	core := engine.NewEngine(broker, broker.StateStore(),
		append(engineOpts, engine.WithRegistrationObserver(p.Observer()))...)
	if err := p.Start(ctx, core); err != nil {
		rt.unwind()
		return nil, fmt.Errorf("peering start failed: %w", err)
	}
	rt.peering = p
	rt.Engine = peering.WrapEngine(core, p.Router())
	// Outside the router decorator: peer routing answers Invoke before
	// delegating inward, so signing layered any further in would reach only
	// the calls that found no direct route. Signing here also assigns the
	// invocation ID before a route is chosen, so both paths carry the one
	// the assertion binds.
	rt.Engine = signCalls(rt.Engine, signer)
	rt.Engine = control.WrapEngine(rt.Engine, gate)
	// Outermost, outside peering's router decorator: peer routing answers
	// Invoke before delegating inward, so a size check layered any further
	// in is skipped whenever a direct route exists.
	rt.Engine = payload.WrapEngine(rt.Engine, policy, broker)
	return rt, nil
}

// resolvePolicy reconciles the configured payload limit with the limits the
// transports impose. An unset configured limit or peering bound takes its
// default, so a RuntimeConfig assembled in code resolves the same policy as
// one loaded from a validated file.
func resolvePolicy(cfg *project.RuntimeConfig, brokerMax int64, log *slog.Logger) (payload.Policy, error) {
	configured := int64(cfg.MaxPayloadBytes)
	if configured == 0 {
		configured = payload.DefaultConfiguredPayloadBytes
	}
	var peeringMax int64
	if cfg.Peering.Enabled {
		peeringMax = int64(cfg.Peering.MaxMessageBytes)
		if peeringMax == 0 {
			peeringMax = int64(peering.DefaultLimits().MaxMessageBytes)
		}
	}
	policy, err := payload.Resolve(configured, brokerMax, peeringMax)
	if err != nil {
		return payload.Policy{}, fmt.Errorf("payload limit resolution failed: %w", err)
	}
	if policy.MaxPayloadBytes < configured {
		// An external broker is entitled to be stricter than this
		// deployment's configuration, and the runtime honors it — but
		// silently enforcing a limit no configuration file mentions is how
		// an operator ends up debugging a size failure against the wrong
		// number.
		log.Warn("payload limit lowered by the connected broker",
			"configured", configured,
			"enforced", policy.MaxPayloadBytes,
			"broker_maximum", brokerMax)
	}
	return policy, nil
}
