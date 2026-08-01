package project

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/auth/workspace"
)

func TestBuildRuntimeConfigResolvesCredentialsAndServerCA(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	r, err := Load(f.dir, SidecarScope("api"), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var sidecar SidecarConfig
	sidecar.Node.ID = "api"
	sidecar.Node.IPCSocketPath = ".qunerve/run/api.sock"

	rc, err := BuildRuntimeConfig(r, sidecar, time.Now())
	if err != nil {
		t.Fatalf("BuildRuntimeConfig: %v", err)
	}
	if len(rc.NATSCredentials) == 0 {
		t.Error("NATSCredentials is empty")
	}
	if rc.ServerCA == nil {
		t.Error("ServerCA is nil")
	}
	if rc.ClientCertificate != nil {
		t.Error("ClientCertificate is set under client_auth_required: false")
	}
	if rc.BrokerType != "nats" {
		t.Errorf("BrokerType = %q, want the default \"nats\"", rc.BrokerType)
	}
	if rc.ConnectionTimeoutMs != defaultConnectionTimeoutMs {
		t.Errorf("ConnectionTimeoutMs = %d, want the default %d", rc.ConnectionTimeoutMs, defaultConnectionTimeoutMs)
	}
}

func TestBuildRuntimeConfigResolvesClientCertificateWhenPolicyRequiresIt(t *testing.T) {
	f := newProjectFixture(t, workspace.Policy{ClientAuthRequired: true, PeeringIdentities: true})
	r, err := Load(f.dir, SidecarScope("api"), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var sidecar SidecarConfig
	sidecar.Node.ID = "api"
	sidecar.Node.IPCSocketPath = ".qunerve/run/api.sock"

	rc, err := BuildRuntimeConfig(r, sidecar, time.Now())
	if err != nil {
		t.Fatalf("BuildRuntimeConfig: %v", err)
	}
	if rc.ClientCertificate == nil {
		t.Fatal("ClientCertificate is nil under client_auth_required: true")
	}
	if len(rc.ClientCertificate.Certificate) == 0 {
		t.Error("ClientCertificate carries no certificate bytes")
	}
}

func TestBuildRuntimeConfigResolvesPeeringTLSWhenDeclaredAndIssued(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy()) // peering_identities: true
	r, err := Load(f.dir, SidecarScope("api"), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var sidecar SidecarConfig
	sidecar.Node.ID = "api"
	sidecar.Node.IPCSocketPath = ".qunerve/run/api.sock"
	sidecar.Peering.Enabled = true
	sidecar.Peering.ListenAddr = ":9091"

	rc, err := BuildRuntimeConfig(r, sidecar, time.Now())
	if err != nil {
		t.Fatalf("BuildRuntimeConfig: %v", err)
	}
	if rc.Peering.TLS == nil {
		t.Fatal("Peering.TLS is nil though the domain issues peering identities")
	}
	if rc.Peering.TLS.CA == nil {
		t.Error("Peering.TLS.CA is nil")
	}
	if len(rc.Peering.TLS.Certificate.Certificate) == 0 {
		t.Error("Peering.TLS.Certificate carries no certificate bytes")
	}
}

func TestBuildRuntimeConfigNoPeeringTLSWhenNotDeclared(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy()) // peering_identities: true, but this sidecar doesn't ask
	r, err := Load(f.dir, SidecarScope("api"), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var sidecar SidecarConfig
	sidecar.Node.ID = "api"
	sidecar.Node.IPCSocketPath = ".qunerve/run/api.sock"

	rc, err := BuildRuntimeConfig(r, sidecar, time.Now())
	if err != nil {
		t.Fatalf("BuildRuntimeConfig: %v", err)
	}
	if rc.Peering.TLS != nil {
		t.Error("Peering.TLS is set though this sidecar's own declaration never enabled peering")
	}
}

// A sidecar that reaches every callee through the broker still states who it
// is on each call, so its signing identity is resolved whether or not it
// enables direct peering.
func TestBuildRuntimeConfigResolvesIdentityWithoutPeering(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy()) // peering_identities: true
	r, err := Load(f.dir, SidecarScope("api"), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var sidecar SidecarConfig
	sidecar.Node.ID = "api"
	sidecar.Node.IPCSocketPath = ".qunerve/run/api.sock"

	rc, err := BuildRuntimeConfig(r, sidecar, time.Now())
	if err != nil {
		t.Fatalf("BuildRuntimeConfig: %v", err)
	}
	if rc.Identity == nil {
		t.Fatal("Identity is nil though the domain issues identities")
	}
	if rc.Identity.CA == nil || len(rc.Identity.Certificate.Certificate) == 0 {
		t.Error("Identity carries no usable material")
	}
	if rc.Peering.TLS != nil {
		t.Error("Peering.TLS is set though this sidecar never enabled peering")
	}
}

// A domain issuing no identities leaves a sidecar with nothing to sign with,
// which is the shape a deployment without security material already has.
func TestBuildRuntimeConfigNoIdentityWhenPolicyIssuesNone(t *testing.T) {
	f := newProjectFixture(t, workspace.Policy{ClientAuthRequired: false, PeeringIdentities: false})
	r, err := Load(f.dir, SidecarScope("api"), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var sidecar SidecarConfig
	sidecar.Node.ID = "api"
	sidecar.Node.IPCSocketPath = ".qunerve/run/api.sock"

	rc, err := BuildRuntimeConfig(r, sidecar, time.Now())
	if err != nil {
		t.Fatalf("BuildRuntimeConfig: %v", err)
	}
	if rc.Identity != nil {
		t.Error("Identity is set though this domain issues none")
	}
}

// A sidecar declaring peering.enabled: true in a domain whose policy does
// not issue peering identities must be refused, by name, rather than
// silently run without the identity it asked for.
func TestBuildRuntimeConfigRefusesPeeringWhenPolicyDoesNotIssueIt(t *testing.T) {
	f := newProjectFixture(t, workspace.Policy{ClientAuthRequired: false, PeeringIdentities: false})
	r, err := Load(f.dir, SidecarScope("api"), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var sidecar SidecarConfig
	sidecar.Node.ID = "api"
	sidecar.Node.IPCSocketPath = ".qunerve/run/api.sock"
	sidecar.Peering.Enabled = true
	sidecar.Peering.ListenAddr = ":9091"

	_, err = BuildRuntimeConfig(r, sidecar, time.Now())
	if !errors.Is(err, ErrRuntimeConfig) {
		t.Fatalf("err = %v, want ErrRuntimeConfig", err)
	}
	if !strings.Contains(err.Error(), "peering_identities: false") {
		t.Errorf("error does not name the policy: %v", err)
	}
}

func TestBuildRuntimeConfigUnderAuthNoneCarriesNoAuthMaterial(t *testing.T) {
	dir := t.TempDir()
	writeProjectFiles(t, dir, "", "unused", AuthNone, "nats://127.0.0.1:4222")
	r, err := Load(dir, SidecarScope("api"), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var sidecar SidecarConfig
	sidecar.Node.ID = "api"
	sidecar.Node.IPCSocketPath = ".qunerve/run/api.sock"
	sidecar.Peering.Enabled = true
	sidecar.Peering.ListenAddr = ":9091"

	rc, err := BuildRuntimeConfig(r, sidecar, time.Now())
	if err != nil {
		t.Fatalf("BuildRuntimeConfig: %v", err)
	}
	if rc.NATSCredentials != nil || rc.ServerCA != nil || rc.ClientCertificate != nil {
		t.Error("auth: none produced auth material")
	}
	if rc.Peering.TLS != nil {
		t.Error("auth: none produced peering TLS material")
	}
	if !rc.Peering.Enabled {
		t.Error("Peering.Enabled was not carried through under auth: none")
	}
}

// The resolved badge's own signed name must match the declaration being
// built, not merely whatever name Load happened to be called with: a
// caller passing a Resolved built for "api" alongside a declaration for
// "worker" must be refused, not silently produce a RuntimeConfig naming
// "worker" while actually holding "api"'s credentials.
func TestBuildRuntimeConfigRejectsDeclarationNameMismatch(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	r, err := Load(f.dir, SidecarScope("api"), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var sidecar SidecarConfig
	sidecar.Node.ID = "worker"
	sidecar.Node.IPCSocketPath = ".qunerve/run/worker.sock"

	_, err = BuildRuntimeConfig(r, sidecar, time.Now())
	if !errors.Is(err, ErrRuntimeConfig) {
		t.Fatalf("err = %v, want ErrRuntimeConfig", err)
	}
}

func TestBuildRuntimeConfigRequiresSidecarScope(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	r, err := Load(f.dir, BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var sidecar SidecarConfig
	sidecar.Node.ID = "api"
	sidecar.Node.IPCSocketPath = ".qunerve/run/api.sock"

	_, err = BuildRuntimeConfig(r, sidecar, time.Now())
	if !errors.Is(err, ErrRuntimeConfig) {
		t.Fatalf("err = %v, want ErrRuntimeConfig", err)
	}
}

// Required mode has to be reachable from a deployment file: without a
// configuration path it could only be set by constructing a RuntimeConfig in
// code, which no deployment does.
func TestBuildRuntimeConfigCarriesRequiredCallerIdentity(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	r, err := Load(f.dir, SidecarScope("api"), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var sidecar SidecarConfig
	sidecar.Node.ID = "api"
	sidecar.Node.IPCSocketPath = ".qunerve/run/api.sock"

	rc, err := BuildRuntimeConfig(r, sidecar, time.Now())
	if err != nil {
		t.Fatalf("BuildRuntimeConfig: %v", err)
	}
	if rc.RequireCallerIdentity {
		t.Error("caller identity is required by default; permissive is the introduced default")
	}

	r.Deployment.CallerIdentity.Required = true
	rc, err = BuildRuntimeConfig(r, sidecar, time.Now())
	if err != nil {
		t.Fatalf("BuildRuntimeConfig: %v", err)
	}
	if !rc.RequireCallerIdentity {
		t.Error("caller_identity.required: true did not reach the runtime configuration")
	}
}
