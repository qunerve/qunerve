package broker

import (
	"context"
	"fmt"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/qunerve/qunerve/internal/adapter/natsadapter"
	"github.com/qunerve/qunerve/internal/project"
	"github.com/qunerve/qunerve/internal/security/layout"
)

// localProvisionOptions is this single-node managed broker's only
// durability choice — file storage and one replica — for every resource
// it ever provisions.
var localProvisionOptions = natsadapter.ProvisionOptions{Storage: jetstream.FileStorage, Replicas: 1}

// Bootstrap connects to the broker named by snap.ClientURL using the
// resolved bootstrap identity — a provisioning connection distinct from
// every runtime/sidecar connection — confirms reachability with a real
// JetStream request, and idempotently verifies or creates the five named
// deployment resources (QUNERVE_EVENTS, qunerve-state, qunerve-routes,
// qunerve-control, QUNERVE_CONTROL_STATUS).
//
// Under snap.Insecure it connects anonymously over the plaintext endpoint;
// otherwise it loads only <root>/bootstrap/bootstrap.creds, the server CA,
// and — exactly when snap.ClientAuthRequired — the bootstrap client
// keypair. It never reads the operator seed, account signer, CA private
// key, badge-signing key, broker private key, or any badge; those belong
// to the security domain's own authority, not to this project-side
// provisioning path.
//
// It uses natsadapter.ConnectRaw, not Connect: Connect requires these very
// resources to already exist, which would make the first-ever bootstrap of
// a fresh broker impossible.
func Bootstrap(ctx context.Context, snap project.BrokerRenderSnapshot) error {
	adapter := natsadapter.NewNatsAdapter(bootstrapOptions(snap))
	if err := adapter.ConnectRaw(ctx, snap.ClientURL); err != nil {
		return fmt.Errorf("bootstrap connect: %w", err)
	}
	defer adapter.Close()

	if _, err := adapter.JetStream().AccountInfo(ctx); err != nil {
		return fmt.Errorf("bootstrap JetStream request: %w", err)
	}

	if err := adapter.ProvisionEventStream(ctx, localProvisionOptions); err != nil {
		return err
	}
	if err := adapter.ProvisionStateBucket(ctx, localProvisionOptions); err != nil {
		return err
	}
	if err := adapter.ProvisionRoutesBucket(ctx, localProvisionOptions); err != nil {
		return err
	}
	if err := adapter.ProvisionControlStore(ctx, localProvisionOptions); err != nil {
		return err
	}
	return nil
}

// bootstrapOptions resolves the bootstrap connection's transport security
// from snap alone: anonymous plaintext under Insecure, or the bootstrap
// credential plus server CA plus policy-dependent client keypair under
// security: required. It reads no broker/keypair/server material, no
// authority material, and no badge.
func bootstrapOptions(snap project.BrokerRenderSnapshot) natsadapter.Options {
	if snap.Insecure {
		return natsadapter.Options{}
	}

	dep := layout.NewDeployment(snap.Root)
	opts := natsadapter.Options{
		CredentialsFile: dep.BootstrapCreds(),
		ServerCAFile:    dep.TrustCA(),
	}
	if snap.ClientAuthRequired {
		kp := dep.BootstrapKeypair()
		opts.RequireClientAuth = true
		opts.ClientCertFile = kp.Cert()
		opts.ClientKeyFile = kp.Key()
	}
	return opts
}
