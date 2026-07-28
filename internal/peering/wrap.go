package peering

import (
	"context"

	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/ports"
)

// WrapEngine layers direct peer routing over the engine's Invoke, at the
// composition root — the same wrapped-not-inside placement the resiliency
// and control-plane layers use. Every other method delegates unchanged.
//
// Invoke semantics: the router is consulted first; if it reports the
// attempt never started (attempted == false), the call falls back to
// broker subject routing. Once attempted, the direct result is final —
// success or failure, it is never resent through the broker.
func WrapEngine(inner engine.Engine, router ports.PeerRouter) engine.Engine {
	return &routedEngine{Engine: inner, router: router}
}

type routedEngine struct {
	engine.Engine
	router ports.PeerRouter
}

func (e *routedEngine) Invoke(ctx context.Context, serviceName, method string, payload []byte, metadata map[string]string) ([]byte, map[string]string, error) {
	payload_, meta, attempted, err := e.router.InvokeDirect(ctx, serviceName, method, payload, metadata)
	if attempted {
		return payload_, meta, err
	}
	// Pre-attempt failure or no direct route: broker subject routing.
	return e.Engine.Invoke(ctx, serviceName, method, payload, metadata)
}
