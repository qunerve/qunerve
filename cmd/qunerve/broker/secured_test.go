package broker

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/adapter/natsadapter"
	iproject "github.com/qunerve/qunerve/internal/project"
	"github.com/qunerve/qunerve/internal/security/layout"
	"github.com/qunerve/qunerve/internal/security/workspace"
)

// securedBrokerProjectFixture builds a real security: required project —
// a real domain via internal/security/workspace.Create (the same path
// `security new` itself uses), a project bound to its deployment
// subtree, and a loopback broker.conf on a free port — for real TLS/JWT
// trust material rather than a stand-in fixture. Note what this does
// NOT test: it writes security.yaml directly rather than resolving it
// through `deployment bind`, so it does not exercise that bind flow
// itself, and its project directory is not a separate "clone" of
// anything — it is built in place, once, pointed at the real deployment
// subtree workspace.Create produced. Mirrors internal/broker's own
// (unexported) newProjectFixture/writeProjectFiles, duplicated here
// across the package boundary for the same reason child.go's own doc
// comments give for similar duplication elsewhere in this codebase.
func securedBrokerProjectFixture(t *testing.T, policy workspace.Policy) (dir string, depRoot string, port int) {
	t.Helper()
	port = freePort(t)

	root, err := os.MkdirTemp("/tmp", "qbrokersec")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}

	domainRoot := filepath.Join(resolvedRoot, "example-security")
	if err := workspace.Create(workspace.CreateOptions{
		Name: "example-security", Root: domainRoot, Policy: policy,
	}); err != nil {
		t.Fatalf("workspace.Create: %v", err)
	}
	depRoot = filepath.Join(domainRoot, "deployment")

	dir = filepath.Join(resolvedRoot, "proj")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	clientURL := fmt.Sprintf("tls://127.0.0.1:%d", port)
	qunerveYAML := "version: 1\nname: example\nsecurity: required\nbroker:\n  client_url: " + clientURL + "\n"
	if err := os.WriteFile(filepath.Join(dir, "qunerve.yaml"), []byte(qunerveYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	securityYAML := "version: 1\ndomain: example-security\nroot: " + depRoot + "\n"
	if err := os.WriteFile(filepath.Join(dir, "security.yaml"), []byte(securityYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "broker"), 0o700); err != nil {
		t.Fatal(err)
	}
	brokerConf := fmt.Sprintf("host: 127.0.0.1\nport: %d\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n", port)
	if err := os.WriteFile(filepath.Join(dir, "broker", "broker.conf"), []byte(brokerConf), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, depRoot, port
}

// TestCmdStartFullLifecycleSecuredProjectWithClientAuth is the live-suite
// regression for a secured broker: a real domain, real TLS certificates,
// and real operator/account JWTs — not a stand-in TLS fixture. It proves
// the same full start → status → stop lifecycle
// TestCmdStartFullLifecycleInsecureProject proves for security: none also
// holds under security: required with client_auth_required: true, and
// (in the second half, below) that the live broker actually enforces
// client-certificate authentication rather than merely accepting the one
// correctly-configured connection bootstrap happens to use.
//
// This does NOT test a project bound via `deployment bind`, and does not
// exercise cross-kind rejection, badge renewal, or ctl/sidecar live
// connections — those remain separate live-suite work.
func TestCmdStartFullLifecycleSecuredProjectWithClientAuth(t *testing.T) {
	setRunDir(t)
	dir, depRoot, port := securedBrokerProjectFixture(t, workspace.Policy{ClientAuthRequired: true, PeeringIdentities: true})
	chdir(t, dir)
	shrinkStartupWaitDeadline(t, 20*time.Second)

	startOut, err := captureStdout(t, func() error { return startBroker(dir) })
	if err != nil {
		t.Fatalf("startBroker() = %v, want success", err)
	}
	if !contains(startOut, "broker started") {
		t.Errorf("start output = %q, want it to report the broker started", startOut)
	}
	// A secured start must never print the unsecured-deployment warning.
	if contains(startOut, "WARNING") {
		t.Errorf("secured start printed an unsecured-deployment warning: %q", startOut)
	}
	t.Cleanup(func() { stopBroker(dir, true) }) //nolint:errcheck // best-effort

	// Proves enforcement, not merely that the one correctly configured
	// bootstrap connection above happens to work: a connection carrying
	// valid credentials and the right trust CA, but no client
	// certificate, must still be refused by the live broker, since this
	// domain's policy requires client authentication.
	dep := layout.NewDeployment(depRoot)
	clientURL := fmt.Sprintf("tls://127.0.0.1:%d", port)
	noCertAdapter := natsadapter.NewNatsAdapter(natsadapter.Options{
		CredentialsFile: dep.BootstrapCreds(),
		ServerCAFile:    dep.TrustCA(),
	})
	connCtx, connCancel := context.WithTimeout(context.Background(), 5*time.Second)
	connErr := noCertAdapter.Connect(connCtx, clientURL)
	connCancel()
	if connErr == nil {
		noCertAdapter.Close()
		t.Fatal("Connect without a client certificate succeeded against a client_auth_required broker, want it refused")
	}

	statusOut, err := captureStdout(t, func() error { return cmdStatus(nil) })
	if err != nil {
		t.Fatalf("cmdStatus() = %v, want success", err)
	}
	for _, want := range []string{"process:   running", "nats:      ready", "jetstream: ready", "resources: ready"} {
		if !contains(statusOut, want) {
			t.Errorf("status output missing %q:\n%s", want, statusOut)
		}
	}

	stopOut, err := captureStdout(t, func() error { return stopBroker(dir, false) })
	if err != nil {
		t.Fatalf("stopBroker() = %v, want success", err)
	}
	if !contains(stopOut, "stopped") {
		t.Errorf("stop output = %q, want it to report stopped", stopOut)
	}

	if _, err := iproject.Load(dir, iproject.BrokerScope(), time.Now()); err != nil {
		t.Fatalf("Load after stop = %v, want the project to still resolve cleanly", err)
	}
}

// TestStartSucceedsWithAnUnbadgedSidecarDeclaredUnderSecuredBroker is
// TestStartSucceedsWithAnUnbadgedSidecarDeclared's claim proven under a
// real, live secured broker rather than under security: none — that
// test's own fixture never touches security material at all, so it could
// not by itself prove broker-scoped resolution ignores an unbadged
// sidecar specifically because it never resolves sidecar badges, as
// opposed to simply having no security material to fail on in the first
// place. Here a real domain, real TLS certificates, and real
// operator/account JWTs are all present (securedBrokerProjectFixture),
// and client-certificate enforcement is on, so an unbadged sidecar
// declaration failing to block startup is proof broker-scoped resolution
// itself never opens sidecars/, not an accident of an unsecured fixture.
func TestStartSucceedsWithAnUnbadgedSidecarDeclaredUnderSecuredBroker(t *testing.T) {
	setRunDir(t)
	dir, _, _ := securedBrokerProjectFixture(t, workspace.Policy{ClientAuthRequired: true, PeeringIdentities: true})
	chdir(t, dir)
	shrinkStartupWaitDeadline(t, 20*time.Second)

	if _, err := iproject.CreateSidecar(dir, "payment"); err != nil {
		t.Fatalf("CreateSidecar() = %v, want success", err)
	}
	// Deliberately no badge issued for "payment" — under security:
	// required this would fail `sidecar start`/`validate` outright; the
	// only question here is whether broker-scoped resolution touches
	// sidecars/ at all, which it must not.

	if err := startBroker(dir); err != nil {
		t.Fatalf("startBroker() with an unbadged sidecar declared under a secured project = %v, want success", err)
	}
	t.Cleanup(func() { stopBroker(dir, true) }) //nolint:errcheck // best-effort
}
