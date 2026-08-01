package compose

import (
	"context"
	"errors"
	"time"

	"github.com/qunerve/qunerve/internal/adapter/natsadapter"
	"github.com/qunerve/qunerve/internal/core/control"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/core/payload"
	"github.com/qunerve/qunerve/internal/peering"
	"github.com/qunerve/qunerve/internal/tracing"
)

// tracingFlushTimeout bounds the final span flush during shutdown.
const tracingFlushTimeout = 5 * time.Second

// Runtime is an assembled core: the engine wired to its broker and state
// store, plus the tracing pipeline and — when enabled — the direct peering
// driver. Close releases everything in reverse order of construction.
type Runtime struct {
	Engine  engine.Engine
	Tracing *tracing.Tracing
	// InstanceID is this process's own launch identity, as given to
	// NewRuntime — exposed so a caller can hand it back out over its own
	// control surface (e.g. the Status RPC), letting a CLI managing
	// tracked instances by PID confirm a live PID still belongs to the
	// instance it started rather than a process the OS has since reused
	// that PID for.
	InstanceID string

	broker     *natsadapter.NatsAdapter
	peering    *peering.Peering
	reconciler *control.Reconciler
	policy     payload.Policy
}

// PayloadLimits reports the limits this runtime enforces on what an
// application may send. They are resolved once, when the broker connection
// is established, and do not change for the process lifetime — a caller may
// read them once and cache the result.
func (r *Runtime) PayloadLimits() payload.Policy { return r.policy }

// unwind releases a partially constructed runtime.
func (r *Runtime) unwind() {
	if r.reconciler != nil {
		r.reconciler.Close() //nolint:errcheck // unwinding a failed build
	}
	ctx, cancel := context.WithTimeout(context.Background(), tracingFlushTimeout)
	defer cancel()
	r.Tracing.Shutdown(ctx) //nolint:errcheck // unwinding a failed build
	r.broker.Close()        //nolint:errcheck // unwinding a failed build
}

// Peering exposes the peering driver for observability and readiness
// probes; nil when peering is disabled.
func (r *Runtime) Peering() *peering.Peering { return r.peering }

// BrokerConnected reports whether the broker connection is currently
// healthy — the signal behind the Status RPC's grpcadapter.StatusSource,
// consumed by `qunerve ps` to tell a running-but-unreachable instance apart
// from one that's genuinely ready.
func (r *Runtime) BrokerConnected() bool { return r.broker.Connected() }

// Drain executes the peering withdraw sequence: announce withdraw to
// peers, finish in-flight forwarded invocations, stop the peering
// listener. The daemon calls it BEFORE stopping the app-facing server —
// draining invocations still need the local application reachable.
// Idempotent; a no-op when peering is disabled.
func (r *Runtime) Drain() error {
	if r.peering == nil {
		return nil
	}
	p := r.peering
	r.peering = nil
	return p.Close()
}

// Close drains peering if Drain has not run, then flushes pending spans
// and closes the broker connection.
func (r *Runtime) Close() error {
	errs := []error{r.Drain()}
	if r.reconciler != nil {
		errs = append(errs, r.reconciler.Close())
	}
	ctx, cancel := context.WithTimeout(context.Background(), tracingFlushTimeout)
	defer cancel()
	errs = append(errs, r.Tracing.Shutdown(ctx), r.broker.Close())
	return errors.Join(errs...)
}
