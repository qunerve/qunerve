package config

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"github.com/qunerve/qunerve/internal/project"
)

// Resolve converts the legacy file-path-based Config into the in-memory
// RuntimeConfig consumed by compose.NewRuntime. It reads every referenced
// security artifact once so runtime composition never reopens credential
// files.
//
// This compatibility path exists for clients constructed from the legacy
// config. Project-aware commands use internal/project's scoped loader instead.
func (c *Config) Resolve() (*project.RuntimeConfig, error) {
	rc := &project.RuntimeConfig{
		NodeID:              c.Node.ID,
		IPCSocketPath:       c.Node.IPCSocketPath,
		BrokerType:          c.Broker.Type,
		BrokerURL:           c.Broker.URL,
		ConnectionTimeoutMs: c.Broker.ConnectionTimeoutMs,
		MaxPayloadBytes:     c.Broker.MaxPayloadBytes,
		Tracing: project.TracingDeclaration{
			Enabled:      c.Tracing.Enabled,
			OTLPEndpoint: c.Tracing.OTLPEndpoint,
		},
		Peering: project.ResolvedPeering{
			Enabled:           c.Peering.Enabled,
			ListenAddr:        c.Peering.ListenAddr,
			AdvertiseAddr:     c.Peering.AdvertiseAddr,
			DrainDeadlineMs:   c.Peering.DrainDeadlineMs,
			MaxConnections:    c.Peering.MaxConnections,
			MaxStreamsPerPeer: c.Peering.MaxStreamsPerPeer,
			MaxMessageBytes:   c.Peering.MaxMessageBytes,
		},
	}

	if c.Broker.CredentialsFile != "" {
		data, err := os.ReadFile(c.Broker.CredentialsFile)
		if err != nil {
			return nil, fmt.Errorf("read broker.credentials_file: %w", err)
		}
		rc.NATSCredentials = data
	}
	if c.Broker.TLS.ServerCAFile != "" {
		pool, err := loadCAPool(c.Broker.TLS.ServerCAFile)
		if err != nil {
			return nil, fmt.Errorf("read broker.tls.server_ca_file: %w", err)
		}
		rc.ServerCA = pool
	}
	if c.Broker.TLS.ClientAuth == "required" {
		cert, err := tls.LoadX509KeyPair(c.Broker.TLS.ClientCertFile, c.Broker.TLS.ClientKeyFile)
		if err != nil {
			return nil, fmt.Errorf("read broker.tls.client_cert_file/client_key_file: %w", err)
		}
		rc.ClientCertificate = &cert
	}
	if c.Peering.TLS.CAFile != "" {
		pool, err := loadCAPool(c.Peering.TLS.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read peering.tls.ca_file: %w", err)
		}
		cert, err := tls.LoadX509KeyPair(c.Peering.TLS.CertFile, c.Peering.TLS.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("read peering.tls.cert_file/key_file: %w", err)
		}
		// The same material serves as this runtime's signing identity, as it
		// does on the project-aware path: a runtime holding an identity
		// certificate states who it is on every call, whether or not it also
		// listens for direct peers. Resolving it only into Peering.TLS would
		// leave a legacy-configured runtime unable to sign while an
		// identically credentialed project-configured one could.
		rc.Peering.TLS = &project.ResolvedPeeringTLS{CA: pool, Certificate: cert}
		rc.Identity = &project.ResolvedIdentity{CA: pool, Certificate: cert}
	}
	return rc, nil
}

func loadCAPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: cannot parse certificate", path)
	}
	return pool, nil
}
