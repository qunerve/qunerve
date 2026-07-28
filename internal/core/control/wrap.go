package control

import (
	"context"

	"github.com/qunerve/qunerve/internal/core/engine"
)

// WrapEngine gates a local application's own outbound Invoke calls through
// gate — the same engine.AdmissionGate passed to engine.WithAdmissionGate,
// so one gate enforces both directions. Wrapped outermost,
// after peering.WrapEngine, so a peer-routed outbound call is gated
// identically to a broker-routed one. Every other method, including
// DispatchLocal, delegates unchanged — inbound delivery is already covered
// by the AdmissionGate consulted inside ServeSession.deliver.
func WrapEngine(inner engine.Engine, gate engine.AdmissionGate) engine.Engine {
	return &gatedEngine{Engine: inner, gate: gate}
}

type gatedEngine struct {
	engine.Engine
	gate engine.AdmissionGate
}

func (e *gatedEngine) Invoke(ctx context.Context, serviceName, method string, payload []byte, metadata map[string]string) ([]byte, map[string]string, error) {
	req := engine.AdmissionRequest{ServiceName: serviceName, Method: method, Metadata: metadata}
	if err := e.gate.Allow(ctx, req); err != nil {
		return nil, nil, err
	}
	return e.Engine.Invoke(ctx, serviceName, method, payload, metadata)
}
