package project

import (
	"errors"
	"fmt"
	"net/url"
	"os"

	"gopkg.in/yaml.v3"

	"github.com/qunerve/qunerve/internal/auth/layout"
	"github.com/qunerve/qunerve/internal/core/payload"
)

// schemaVersion is the only version any file this package reads may
// declare. There is no migration path in version 1: an unknown version is
// refused rather than guessed at.
const schemaVersion = 1

// AuthMode is qunerve.yaml's auth field. It is declared, never
// inferred, so a project missing its binding — the ordinary state of a fresh
// clone — cannot be
// mistaken for one that never wanted auth.
type AuthMode string

const (
	AuthRequired AuthMode = "required"
	AuthNone     AuthMode = "none"
)

// defaultConnectionTimeoutMs mirrors internal/config's own default: absent
// from qunerve.yaml, not zero.
const defaultConnectionTimeoutMs = 5000

// DeploymentConfig is the strictly decoded qunerve.yaml: identity, auth
// mode, how clients reach the broker, and deployment-wide settings that do
// not belong in the per-sidecar schema —
// broker.type, connection_timeout_ms, and tracing. None of these name a
// credential, a certificate, or a CA; every one of those is resolved from
// the binding's root and a badge instead.
type DeploymentConfig struct {
	Version        int                       `yaml:"version"`
	Name           string                    `yaml:"name"`
	Auth           AuthMode                  `yaml:"auth"`
	Broker         BrokerDeclaration         `yaml:"broker"`
	Tracing        TracingDeclaration        `yaml:"tracing"`
	CallerIdentity CallerIdentityDeclaration `yaml:"caller_identity"`
}

// CallerIdentityDeclaration is qunerve.yaml's caller_identity: block. It is
// deployment-wide because a caller and its callee must agree: a callee that
// demands assertions while callers in the same deployment still send none
// would refuse traffic that is otherwise correct.
//
// Required is false by default, which admits a caller that sends no assertion
// and delivers it as unverified. It is turned on once every sidecar in the
// deployment signs. An assertion that is present and invalid is refused
// either way, so the default is not a way to opt out of verification.
type CallerIdentityDeclaration struct {
	Required bool `yaml:"required"`
}

// BrokerDeclaration is qunerve.yaml's broker: block. ClientAuth is not a
// field here — whether the broker demands a client certificate is decided
// once, for the life of the domain, in the domain's own authority.yaml
// and cannot be adjusted per deployment.
type BrokerDeclaration struct {
	ClientURL string `yaml:"client_url"`
	// Type selects the broker driver. Empty defaults to "nats", the only
	// driver supported today — matching internal/config's own default.
	Type string `yaml:"type"`
	// ConnectionTimeoutMs bounds the initial connection. Empty defaults to
	// 5000.
	ConnectionTimeoutMs int `yaml:"connection_timeout_ms"`
	// MaxPayloadBytes is the largest payload an application may send. It is
	// deployment-wide because the broker's own max_payload is generated
	// from it: a per-sidecar figure could not be reconciled with one broker
	// setting. Empty defaults to 4 MiB.
	MaxPayloadBytes int `yaml:"max_payload_bytes"`
}

// effectiveMaxPayloadBytes reports the configured payload limit, or the
// default when unset.
func (c *DeploymentConfig) effectiveMaxPayloadBytes() int {
	if c.Broker.MaxPayloadBytes == 0 {
		return payload.DefaultConfiguredPayloadBytes
	}
	return c.Broker.MaxPayloadBytes
}

// TracingDeclaration is qunerve.yaml's tracing: block, unchanged in shape
// from today's per-sidecar equivalent — tracing is deployment-wide, not
// per-process, so it belongs here rather than in sidecars/<name>.yaml.
type TracingDeclaration struct {
	Enabled      bool   `yaml:"enabled"`
	OTLPEndpoint string `yaml:"otlp_endpoint"`
}

func (c *DeploymentConfig) validate() error {
	var errs []error
	if c.Version != schemaVersion {
		errs = append(errs, fmt.Errorf("version %d is not supported (expected %d)", c.Version, schemaVersion))
	}
	if !layout.ValidName(c.Name) {
		errs = append(errs, fmt.Errorf("name %q must be non-empty and use only letters, digits, '-', or '_'", c.Name))
	}
	switch c.Auth {
	case AuthRequired, AuthNone:
	case "":
		errs = append(errs, errors.New(`auth is required and must be "required" or "none" — it is never inferred from a file's presence`))
	default:
		errs = append(errs, fmt.Errorf(`auth %q must be "required" or "none"`, c.Auth))
	}
	if err := c.validateClientURL(); err != nil {
		errs = append(errs, err)
	}
	if c.Broker.Type != "" && c.Broker.Type != "nats" {
		errs = append(errs, fmt.Errorf("broker.type %q is not supported (only \"nats\")", c.Broker.Type))
	}
	if c.Broker.ConnectionTimeoutMs < 0 {
		errs = append(errs, errors.New("broker.connection_timeout_ms must not be negative"))
	}
	if err := payload.ValidateConfigured(int64(c.effectiveMaxPayloadBytes()), 0); err != nil {
		errs = append(errs, fmt.Errorf("broker.%w", err))
	}
	if c.Tracing.Enabled && c.Tracing.OTLPEndpoint == "" {
		errs = append(errs, errors.New("tracing.otlp_endpoint is required when tracing.enabled is true"))
	}
	return errors.Join(errs...)
}

// effectiveBrokerType and effectiveConnectionTimeoutMs apply the defaults
// noted on BrokerDeclaration's fields; validate() only rejects a negative
// timeout, not a zero one, so resolution — not decoding — is where "empty"
// actually becomes a usable value.
func (c *DeploymentConfig) effectiveBrokerType() string {
	if c.Broker.Type == "" {
		return "nats"
	}
	return c.Broker.Type
}

func (c *DeploymentConfig) effectiveConnectionTimeoutMs() int {
	if c.Broker.ConnectionTimeoutMs == 0 {
		return defaultConnectionTimeoutMs
	}
	return c.Broker.ConnectionTimeoutMs
}

// validateClientURL enforces that the auth mode fixes the transport:
// required means tls:// and none means nats://, so the two can
// never disagree with each other.
func (c *DeploymentConfig) validateClientURL() error {
	if c.Broker.ClientURL == "" {
		return errors.New("broker.client_url is required")
	}
	u, err := url.Parse(c.Broker.ClientURL)
	if err != nil {
		return fmt.Errorf("broker.client_url is not a valid URL: %w", err)
	}
	switch c.Auth {
	case AuthRequired:
		if u.Scheme != "tls" {
			return fmt.Errorf("broker.client_url must use tls:// under auth: required (got %q)", u.Scheme)
		}
	case AuthNone:
		if u.Scheme != "nats" {
			return fmt.Errorf("broker.client_url must use nats:// under auth: none (got %q)", u.Scheme)
		}
	}
	if u.Hostname() == "" {
		return errors.New("broker.client_url must name a host")
	}
	return nil
}

// SidecarConfig is one sidecar's declaration: who it is, which port it
// listens on for direct peering, and nothing more. No field here may name
// a credential, a certificate, a CA, or any other auth-material path
// — every one of those is resolved from the binding's root and the
// sidecar's own badge. ipc_socket_path is not an exception to
// that rule: a Unix socket is local process wiring, not a credential
// or trust artifact.
type SidecarConfig struct {
	Node struct {
		ID            string `yaml:"id"`
		IPCSocketPath string `yaml:"ipc_socket_path"`
	} `yaml:"node"`
	Peering PeeringDeclaration `yaml:"peering"`
}

// PeeringDeclaration is one sidecar's peering: block: local network
// position and limits, unchanged in shape from today's per-sidecar
// equivalent. It carries no TLS block — a peering identity, when the
// domain's policy issues one, comes from this sidecar's own badge, never
// from a path named here.
type PeeringDeclaration struct {
	Enabled       bool   `yaml:"enabled"`
	ListenAddr    string `yaml:"listen_addr"`
	AdvertiseAddr string `yaml:"advertise_addr"`
	// DrainDeadlineMs bounds the withdraw drain on shutdown; zero means the
	// default (30000).
	DrainDeadlineMs   int `yaml:"drain_deadline_ms"`
	MaxConnections    int `yaml:"max_connections"`
	MaxStreamsPerPeer int `yaml:"max_streams_per_peer"`
	MaxMessageBytes   int `yaml:"max_message_bytes"`
}

func (c *SidecarConfig) validate() error {
	var errs []error
	if !layout.ValidName(c.Node.ID) {
		errs = append(errs, fmt.Errorf("node.id %q must be non-empty and use only letters, digits, '-', or '_'", c.Node.ID))
	}
	if c.Node.IPCSocketPath == "" {
		errs = append(errs, errors.New("node.ipc_socket_path is required"))
	}
	if c.Peering.Enabled && c.Peering.ListenAddr == "" {
		errs = append(errs, errors.New("peering.listen_addr is required when peering.enabled is true"))
	}
	if c.Peering.DrainDeadlineMs < 0 {
		errs = append(errs, errors.New("peering.drain_deadline_ms must not be negative"))
	}
	return errors.Join(errs...)
}

// Binding is the project's auth.yaml: three fields, none of them
// secret. It is never in source control, so a missing file on an otherwise
// valid project means only that `qunerve auth config` has not run here yet —
// not that the project is broken.
type Binding struct {
	Version int    `yaml:"version"`
	Domain  string `yaml:"domain"`
	Root    string `yaml:"root"`
}

func (b *Binding) validate() error {
	var errs []error
	if b.Version != schemaVersion {
		errs = append(errs, fmt.Errorf("version %d is not supported (expected %d)", b.Version, schemaVersion))
	}
	if !layout.ValidName(b.Domain) {
		errs = append(errs, fmt.Errorf("domain %q must be non-empty and use only letters, digits, '-', or '_'", b.Domain))
	}
	if b.Root == "" {
		errs = append(errs, errors.New("root is required"))
	}
	return errors.Join(errs...)
}

// tlsPolicyDocument is bundle.yaml's TLS-issuance-policy snapshot, on
// the project side of the boundary. It mirrors
// internal/auth/workspace's own policy shape rather than importing it —
// workspace holds the authority and is closed to this package.
type tlsPolicyDocument struct {
	Broker struct {
		ClientAuthRequired bool `yaml:"client_auth_required"`
	} `yaml:"broker"`
	Peering struct {
		IdentitiesEnabled bool `yaml:"identities_enabled"`
	} `yaml:"peering"`
}

// tlsPolicy is the decoded form of tlsPolicyDocument. A badge's embedded
// identity set must match this policy exactly.
type tlsPolicy struct {
	ClientAuthRequired bool
	PeeringIdentities  bool
}

func (d tlsPolicyDocument) decode() tlsPolicy {
	return tlsPolicy{
		ClientAuthRequired: d.Broker.ClientAuthRequired,
		PeeringIdentities:  d.Peering.IdentitiesEnabled,
	}
}

// bundleYAMLDocument is <root>/bundle.yaml: the domain's identity
// and the policy snapshot every badge is checked against.
type bundleYAMLDocument struct {
	Version int               `yaml:"version"`
	Domain  string            `yaml:"domain"`
	TLS     tlsPolicyDocument `yaml:"tls"`
}

// marshalDocument encodes doc as YAML with a leading comment naming the
// file, matching the header every hand-written document in this schema
// carries and the convention internal/auth/workspace's own
// marshalDocument already uses.
func marshalDocument(header string, doc any) ([]byte, error) {
	body, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", header, err)
	}
	return append([]byte("# "+header+"\n"), body...), nil
}

// decodeStrict reads a YAML document, rejecting unknown top-level fields so
// a typo in auth-relevant configuration fails loudly instead of
// silently taking a default. This matches the decoding convention already
// used across the project's other configuration (internal/config.Load);
// unlike a badge payload, none of these documents are signed, so there is
// no ambiguity a duplicate-key scan would need to close.
func decodeStrict(path string, out any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	return dec.Decode(out)
}
