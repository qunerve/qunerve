package config

import (
	"github.com/qunerve/qunerve/internal/natspki"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "qunerve.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const validYAML = `
node:
  id: "node-sidecar-a"
  ipc_socket_path: "/tmp/qunerve-a.sock"
broker:
  type: "nats"
  url: "nats://127.0.0.1:4222"
  connection_timeout_ms: 2500
tracing:
  enabled: false
  otlp_endpoint: ""
security:
  allow_insecure_broker: true
`

func TestLoadValid(t *testing.T) {
	cfg, err := Load(writeConfig(t, validYAML))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Node.ID != "node-sidecar-a" {
		t.Errorf("Node.ID = %q", cfg.Node.ID)
	}
	if cfg.Node.IPCSocketPath != "/tmp/qunerve-a.sock" {
		t.Errorf("Node.IPCSocketPath = %q", cfg.Node.IPCSocketPath)
	}
	if cfg.Broker.ConnectionTimeoutMs != 2500 {
		t.Errorf("ConnectionTimeoutMs = %d, want 2500", cfg.Broker.ConnectionTimeoutMs)
	}
}

func TestLoadValidSecure(t *testing.T) {
	cfg, err := Load(writeConfig(t, `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "tls://127.0.0.1:4222"
  credentials_file: "/etc/qunerve/nats/runtime.creds"
  tls:
    server_ca_file: "/etc/qunerve/nats/server-ca.pem"
    client_auth: "required"
    client_cert_file: "/etc/qunerve/nats/client-cert.pem"
    client_key_file: "/etc/qunerve/nats/client-key.pem"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Broker.CredentialsFile != "/etc/qunerve/nats/runtime.creds" {
		t.Errorf("CredentialsFile = %q", cfg.Broker.CredentialsFile)
	}
	if cfg.Broker.TLS.ServerCAFile != "/etc/qunerve/nats/server-ca.pem" {
		t.Errorf("ServerCAFile = %q", cfg.Broker.TLS.ServerCAFile)
	}
	if cfg.Broker.TLS.ClientAuth != "required" {
		t.Errorf("ClientAuth = %q, want required", cfg.Broker.TLS.ClientAuth)
	}
	if cfg.Broker.TLS.ClientCertFile != "/etc/qunerve/nats/client-cert.pem" {
		t.Errorf("ClientCertFile = %q", cfg.Broker.TLS.ClientCertFile)
	}
	if cfg.Broker.TLS.ClientKeyFile != "/etc/qunerve/nats/client-key.pem" {
		t.Errorf("ClientKeyFile = %q", cfg.Broker.TLS.ClientKeyFile)
	}
}

func TestLoadValidPeeringTLS(t *testing.T) {
	cfg, err := Load(writeConfig(t, `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "nats://127.0.0.1:4222"
security:
  allow_insecure_broker: true
peering:
  enabled: true
  listen_addr: ":9091"
  tls:
    ca_file: "/etc/qunerve/peering/ca.pem"
    cert_file: "/etc/qunerve/peering/cert.pem"
    key_file: "/etc/qunerve/peering/key.pem"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Peering.TLS.CAFile != "/etc/qunerve/peering/ca.pem" {
		t.Errorf("CAFile = %q", cfg.Peering.TLS.CAFile)
	}
	if cfg.Peering.TLS.CertFile != "/etc/qunerve/peering/cert.pem" {
		t.Errorf("CertFile = %q", cfg.Peering.TLS.CertFile)
	}
	if cfg.Peering.TLS.KeyFile != "/etc/qunerve/peering/key.pem" {
		t.Errorf("KeyFile = %q", cfg.Peering.TLS.KeyFile)
	}
}

func TestLoadAppliesTimeoutDefault(t *testing.T) {
	cfg, err := Load(writeConfig(t, `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "nats://127.0.0.1:4222"
security:
  allow_insecure_broker: true
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Broker.ConnectionTimeoutMs != 5000 {
		t.Errorf("ConnectionTimeoutMs = %d, want default 5000", cfg.Broker.ConnectionTimeoutMs)
	}
}

func TestLoadRejectsInvalid(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "missing node id",
			yaml: `
node:
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "nats://127.0.0.1:4222"
security:
  allow_insecure_broker: true
`,
			wantErr: "node.id is required",
		},
		{
			name: "missing socket path",
			yaml: `
node:
  id: "n1"
broker:
  type: "nats"
  url: "nats://127.0.0.1:4222"
security:
  allow_insecure_broker: true
`,
			wantErr: "node.ipc_socket_path is required",
		},
		{
			name: "unsupported broker type",
			yaml: `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "kafka"
  url: "kafka://127.0.0.1:9092"
`,
			wantErr: `broker.type "kafka" is not supported`,
		},
		{
			name: "missing broker url",
			yaml: `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
`,
			wantErr: "broker.url is required",
		},
		{
			name: "tracing enabled without endpoint",
			yaml: `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "nats://127.0.0.1:4222"
tracing:
  enabled: true
security:
  allow_insecure_broker: true
`,
			wantErr: "tracing.otlp_endpoint is required",
		},
		{
			name: "insecure broker url rejected by default",
			yaml: `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "nats://127.0.0.1:4222"
`,
			wantErr: "must use tls://",
		},
		{
			name: "unsupported broker url scheme",
			yaml: `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "http://127.0.0.1:4222"
`,
			wantErr: `broker.url scheme "http" is not supported`,
		},
		{
			name: "tls url missing credentials file",
			yaml: `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "tls://127.0.0.1:4222"
  tls:
    server_ca_file: "/etc/qunerve/nats/server-ca.pem"
`,
			wantErr: "broker.credentials_file is required",
		},
		{
			name: "tls url missing server ca file",
			yaml: `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "tls://127.0.0.1:4222"
  credentials_file: "/etc/qunerve/nats/runtime.creds"
`,
			wantErr: "broker.tls.server_ca_file is required",
		},
		{
			name: "invalid client_auth value",
			yaml: `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "tls://127.0.0.1:4222"
  credentials_file: "/etc/qunerve/nats/runtime.creds"
  tls:
    server_ca_file: "/etc/qunerve/nats/server-ca.pem"
    client_auth: "sometimes"
`,
			wantErr: `broker.tls.client_auth "sometimes" must be "required" or "disabled"`,
		},
		{
			name: "client_auth required without cert files",
			yaml: `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "tls://127.0.0.1:4222"
  credentials_file: "/etc/qunerve/nats/runtime.creds"
  tls:
    server_ca_file: "/etc/qunerve/nats/server-ca.pem"
    client_auth: "required"
`,
			wantErr: "broker.tls.client_cert_file and broker.tls.client_key_file are required",
		},
		{
			name: "peering tls partially configured",
			yaml: `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "nats://127.0.0.1:4222"
security:
  allow_insecure_broker: true
peering:
  enabled: true
  listen_addr: ":9091"
  tls:
    ca_file: "/etc/qunerve/peering/ca.pem"
`,
			wantErr: "peering.tls.ca_file, peering.tls.cert_file, and peering.tls.key_file are all required",
		},
		{
			name: "unknown field rejected",
			yaml: `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
  bogus_field: true
broker:
  type: "nats"
  url: "nats://127.0.0.1:4222"
`,
			wantErr: "bogus_field",
		},
		{
			name: "control block rejected as unknown field",
			yaml: `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "nats://127.0.0.1:4222"
security:
  allow_insecure_broker: true
control:
  enabled: true
`,
			wantErr: "control",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tt.yaml))
			if err == nil {
				t.Fatal("Load succeeded, want error")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q does not contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "absent.yaml")); err == nil {
		t.Fatal("Load succeeded on missing file, want error")
	}
}

// The peering certificate a legacy config file names is also this runtime's
// signing identity. Resolving it only into Peering.TLS would leave a
// legacy-configured runtime unable to state who it is on a call, while an
// identically credentialed project-configured one could.
func TestResolveKeepsThePeeringCertificateAsSigningIdentity(t *testing.T) {
	ca, err := natspki.GenerateCA()
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}
	uri, err := url.Parse("spiffe://qunerve/n1")
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.IssueLeaf("n1", nil, natspki.WithURISAN(uri))
	if err != nil {
		t.Fatalf("IssueLeaf: %v", err)
	}
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	certFile := filepath.Join(dir, "cert.pem")
	keyFile := filepath.Join(dir, "key.pem")
	for path, data := range map[string][]byte{caFile: ca.CertPEM, certFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}

	cfg, err := Load(writeConfig(t, `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "nats://127.0.0.1:4222"
security:
  allow_insecure_broker: true
peering:
  enabled: true
  listen_addr: ":9091"
  tls:
    ca_file: "`+caFile+`"
    cert_file: "`+certFile+`"
    key_file: "`+keyFile+`"
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rc, err := cfg.Resolve()
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if rc.Identity == nil {
		t.Fatal("Identity is nil though the config names a peering certificate")
	}
	if rc.Identity.CA == nil || len(rc.Identity.Certificate.Certificate) == 0 {
		t.Error("Identity carries no usable material")
	}
	if rc.Peering.TLS == nil {
		t.Error("Peering.TLS was lost")
	}
}

// A config file naming no peering certificate leaves nothing to sign with,
// rather than a half-populated identity.
func TestResolveWithoutPeeringTLSResolvesNoSigningIdentity(t *testing.T) {
	cfg, err := Load(writeConfig(t, `
node:
  id: "n1"
  ipc_socket_path: "/tmp/q.sock"
broker:
  type: "nats"
  url: "nats://127.0.0.1:4222"
security:
  allow_insecure_broker: true
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	rc, err := cfg.Resolve()
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if rc.Identity != nil {
		t.Error("Identity is set though the config names no certificate")
	}
}
