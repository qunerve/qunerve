package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"

	"gopkg.in/yaml.v3"

	"github.com/qunerve/qunerve/internal/core/payload"
)

const defaultConnectionTimeoutMs = 5000

type Config struct {
	Node     Node     `yaml:"node"`
	Broker   Broker   `yaml:"broker"`
	Tracing  Tracing  `yaml:"tracing"`
	Security Security `yaml:"security"`
	Peering  Peering  `yaml:"peering"`
}

type Node struct {
	ID            string `yaml:"id"`
	IPCSocketPath string `yaml:"ipc_socket_path"`
}

type Broker struct {
	Type                string    `yaml:"type"`
	URL                 string    `yaml:"url"`
	ConnectionTimeoutMs int       `yaml:"connection_timeout_ms"`
	CredentialsFile     string    `yaml:"credentials_file"`
	TLS                 BrokerTLS `yaml:"tls"`
	// MaxPayloadBytes is the largest payload an application may send. It is
	// the one setting that expresses the limit: the broker's own
	// max_payload is generated from it, and the peering message bound is
	// validated against it, so an operator raising the limit changes this
	// number alone. Zero means the default.
	MaxPayloadBytes int `yaml:"max_payload_bytes"`
}

// BrokerTLS configures the runtime's transport security to NATS.
type BrokerTLS struct {
	// ServerCAFile verifies the NATS server certificate. Required when
	// broker.url uses the tls:// scheme.
	ServerCAFile string `yaml:"server_ca_file"`
	// ClientAuth is "required" or "disabled" (default). It is the runtime's
	// only signal for whether NATS requires a client certificate — never
	// inferred from whether the cert fields happen to be set.
	ClientAuth     string `yaml:"client_auth"`
	ClientCertFile string `yaml:"client_cert_file"`
	ClientKeyFile  string `yaml:"client_key_file"`
}

type Tracing struct {
	Enabled      bool   `yaml:"enabled"`
	OTLPEndpoint string `yaml:"otlp_endpoint"`
}

type Security struct {
	// AllowInsecureBroker permits a plaintext nats:// broker.url. It exists
	// only for local development and defaults to false.
	AllowInsecureBroker bool `yaml:"allow_insecure_broker"`
}

// Peering configures the direct data-plane driver. Disabled by default.
// Unauthenticated unless peering.tls is set; enabling it without TLS is
// safe only on trusted, isolated networks.
type Peering struct {
	Enabled bool `yaml:"enabled"`
	// ListenAddr is the peering listener bind address (host:port).
	ListenAddr string `yaml:"listen_addr"`
	// AdvertiseAddr is the address peers dial; defaults to listen_addr.
	AdvertiseAddr string `yaml:"advertise_addr"`
	// DrainDeadlineMs bounds the withdraw drain on shutdown; defaults to
	// 30000 and must stay within the platform's termination grace.
	DrainDeadlineMs int `yaml:"drain_deadline_ms"`
	// Peering listener limits; zero means the default.
	MaxConnections    int `yaml:"max_connections"`
	MaxStreamsPerPeer int `yaml:"max_streams_per_peer"`
	MaxMessageBytes   int `yaml:"max_message_bytes"`
	// TLS enables mutual TLS on the peering port. Optional: unset
	// preserves today's plaintext peering; once set, all three fields are
	// required and unverified/plaintext peers are rejected.
	TLS PeeringTLS `yaml:"tls"`
}

// PeeringTLS configures mutual TLS for the direct peering data plane — a
// CA and identity dedicated to peering, separate from the broker's own
// TLS material.
type PeeringTLS struct {
	// CAFile is the peering CA's public certificate — the trust anchor both
	// verifying a dialing peer's client cert and a peer's server cert.
	CAFile string `yaml:"ca_file"`
	// CertFile is this sidecar's own peering identity certificate.
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// Load reads, parses, and validates the configuration file at path.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()

	cfg := &Config{
		Broker: Broker{
			ConnectionTimeoutMs: defaultConnectionTimeoutMs,
			MaxPayloadBytes:     payload.DefaultConfiguredPayloadBytes,
		},
	}
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Validate enforces the configuration schema's required fields and
// cross-field rules.
func (c *Config) Validate() error {
	var errs []error

	if c.Node.ID == "" {
		errs = append(errs, errors.New("node.id is required"))
	}
	if c.Node.IPCSocketPath == "" {
		errs = append(errs, errors.New("node.ipc_socket_path is required"))
	}
	if c.Broker.Type == "" {
		errs = append(errs, errors.New("broker.type is required"))
	} else if c.Broker.Type != "nats" {
		errs = append(errs, fmt.Errorf("broker.type %q is not supported in the MVP (only \"nats\")", c.Broker.Type))
	}
	if c.Broker.URL == "" {
		errs = append(errs, errors.New("broker.url is required"))
	} else if u, err := url.Parse(c.Broker.URL); err != nil {
		errs = append(errs, fmt.Errorf("broker.url is not a valid URL: %w", err))
	} else {
		switch u.Scheme {
		case "tls":
			if c.Broker.CredentialsFile == "" {
				errs = append(errs, errors.New("broker.credentials_file is required when broker.url uses tls://"))
			}
			if c.Broker.TLS.ServerCAFile == "" {
				errs = append(errs, errors.New("broker.tls.server_ca_file is required when broker.url uses tls://"))
			}
			switch c.Broker.TLS.ClientAuth {
			case "", "disabled":
			case "required":
				if c.Broker.TLS.ClientCertFile == "" || c.Broker.TLS.ClientKeyFile == "" {
					errs = append(errs, errors.New("broker.tls.client_cert_file and broker.tls.client_key_file are required when broker.tls.client_auth is \"required\""))
				}
			default:
				errs = append(errs, fmt.Errorf("broker.tls.client_auth %q must be \"required\" or \"disabled\"", c.Broker.TLS.ClientAuth))
			}
		case "nats":
			if !c.Security.AllowInsecureBroker {
				errs = append(errs, errors.New("broker.url must use tls:// unless security.allow_insecure_broker is true"))
			}
		default:
			errs = append(errs, fmt.Errorf("broker.url scheme %q is not supported (use tls:// or nats://)", u.Scheme))
		}
	}
	if c.Broker.ConnectionTimeoutMs <= 0 {
		errs = append(errs, errors.New("broker.connection_timeout_ms must be positive"))
	}
	if c.Tracing.Enabled && c.Tracing.OTLPEndpoint == "" {
		errs = append(errs, errors.New("tracing.otlp_endpoint is required when tracing.enabled is true"))
	}
	if c.Peering.Enabled && c.Peering.ListenAddr == "" {
		errs = append(errs, errors.New("peering.listen_addr is required when peering.enabled is true"))
	}
	if c.Peering.DrainDeadlineMs < 0 {
		errs = append(errs, errors.New("peering.drain_deadline_ms must not be negative"))
	}
	// The peering bound participates only when peering is enabled, and only
	// when it is set: an unset bound takes the listener's own default,
	// which already clears any permitted payload limit.
	peeringMax := 0
	if c.Peering.Enabled {
		peeringMax = c.Peering.MaxMessageBytes
	}
	if err := payload.ValidateConfigured(int64(c.Broker.MaxPayloadBytes), int64(peeringMax)); err != nil {
		errs = append(errs, fmt.Errorf("broker.%w", err))
	}
	tlsSet := c.Peering.TLS.CAFile != "" || c.Peering.TLS.CertFile != "" || c.Peering.TLS.KeyFile != ""
	if tlsSet {
		if c.Peering.TLS.CAFile == "" || c.Peering.TLS.CertFile == "" || c.Peering.TLS.KeyFile == "" {
			errs = append(errs, errors.New("peering.tls.ca_file, peering.tls.cert_file, and peering.tls.key_file are all required when any one of them is set"))
		}
	}
	return errors.Join(errs...)
}
