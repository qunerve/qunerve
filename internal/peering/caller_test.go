package peering

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"

	peeringv1 "github.com/qunerve/qunerve/api/peering/v1"
	"github.com/qunerve/qunerve/internal/core/engine"
	"github.com/qunerve/qunerve/internal/natspki"
)

// recordingDispatcher captures what the peering server established about an
// inbound call before delivering it.
type recordingDispatcher struct {
	peer   *engine.PeerCall
	called chan struct{}
}

func (d *recordingDispatcher) DispatchLocal(_ context.Context, _, _ string, _ []byte, _ map[string]string, peer *engine.PeerCall) ([]byte, map[string]string, error) {
	d.peer = peer
	close(d.called)
	return []byte("ok"), nil, nil
}

// serveWith starts an mTLS peering server backed by dispatcher.
func serveWith(t *testing.T, files TLSFiles, dispatcher LocalDispatcher) string {
	t.Helper()
	cert, pool, err := loadCertAndCA(files)
	if err != nil {
		t.Fatalf("loadCertAndCA: %v", err)
	}
	srv := newServer(dispatcher,
		newSessionManager("server-node", newRouteTable(slog.Default()), nil, slog.Default()),
		Limits{}, serverCredentials(cert, pool), slog.Default())

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go srv.serve(lis) //nolint:errcheck // test server, stopped via t.Cleanup
	t.Cleanup(func() { srv.grpcServer.Stop() })
	return lis.Addr().String()
}

// An inbound invocation carries the identity of the certificate presented on
// its own connection, read from that RPC rather than from a control session:
// this caller never opens one.
func TestInvokeCarriesPresentedCertificateIdentity(t *testing.T) {
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	dispatcher := &recordingDispatcher{called: make(chan struct{})}
	addr := serveWith(t, writeIdentity(t, ca, "server-node"), dispatcher)

	creds, err := clientCredentials(writeIdentity(t, ca, "client-node"), "server-node")
	if err != nil {
		t.Fatalf("clientCredentials: %v", err)
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := peeringv1.NewQunervePeeringClient(conn).Invoke(ctx, &peeringv1.PeerInvokeRequest{
		InvocationId: "inv-1",
		ServiceName:  "inventory",
		Method:       "Reserve",
	}); err != nil {
		t.Fatalf("Invoke: %v", err)
	}

	<-dispatcher.called
	if dispatcher.peer == nil {
		t.Fatal("the peer path established nothing about the call")
	}
	if dispatcher.peer.NodeID != "client-node" {
		t.Errorf("peer node = %q, want client-node", dispatcher.peer.NodeID)
	}
	if dispatcher.peer.InvocationID != "inv-1" {
		t.Errorf("peer invocation ID = %q, want inv-1", dispatcher.peer.InvocationID)
	}
}
