package workspace

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/qunerve/qunerve/internal/auth/layout"
)

// schemaVersion is the only version any of these files may declare. There is
// no migration path in version 1: an unknown version is refused rather than
// guessed at.
const schemaVersion = 1

// ModeLocal records key custody, not intended criticality: this CLI
// generated the keys and stores them as ordinary files. That is equally true
// of a laptop and an offline administrator's machine, so a production domain
// is also "local". Material held in an HSM or supplied by an outside PKI is
// not represented by this mode because the CLI neither creates nor controls it.
const ModeLocal = "local"

// Policy is a domain's TLS issuance policy. It is fixed when the domain is
// created and never changes: it decides what every badge contains and how the
// broker authenticates, and no command has the blast radius to alter that
// afterwards.
type Policy struct {
	// ClientAuthRequired puts a clientAuth certificate in every badge,
	// creates bootstrap/keypair/, and makes the broker demand one.
	ClientAuthRequired bool
	// PeeringIdentities puts a peering certificate in every sidecar badge.
	PeeringIdentities bool
}

// DefaultPolicy is what `qunerve auth new` writes when authority.yaml does not
// declare a policy first.
//
// The asymmetry is deliberate. A peering certificate nobody uses is inert, so
// issuing one by default costs nothing and spares an operator from rebuilding
// the domain when they later adopt peering. Requiring client authentication
// is not inert — the broker then demands a certificate from every client — so
// it stays off until asked for.
func DefaultPolicy() Policy {
	return Policy{ClientAuthRequired: false, PeeringIdentities: true}
}

// DefaultCertificateSANs is the loopback-only set a new domain vouches for.
// Reaching a broker by any other name means adding it and reissuing.
func DefaultCertificateSANs() []string { return []string{"localhost", "127.0.0.1"} }

// policyDocument is the on-disk shape of a Policy, shared by the declaration
// in authority.yaml and the snapshot in bundle.yaml so the two cannot
// drift apart in their encoding.
type policyDocument struct {
	Broker struct {
		ClientAuthRequired bool `yaml:"client_auth_required"`
	} `yaml:"broker"`
	Peering struct {
		IdentitiesEnabled bool `yaml:"identities_enabled"`
	} `yaml:"peering"`
}

func encodePolicy(p Policy) policyDocument {
	var doc policyDocument
	doc.Broker.ClientAuthRequired = p.ClientAuthRequired
	doc.Peering.IdentitiesEnabled = p.PeeringIdentities
	return doc
}

func (d policyDocument) decode() Policy {
	return Policy{
		ClientAuthRequired: d.Broker.ClientAuthRequired,
		PeeringIdentities:  d.Peering.IdentitiesEnabled,
	}
}

// authorityDocument is the domain's own metadata: authority.yaml.
//
// It holds no secrets and no paths. The tls block is immutable; the broker
// block is not, which is why the file separates them and why every message
// that sends a user here names which part to edit.
type authorityDocument struct {
	Version int            `yaml:"version"`
	Name    string         `yaml:"name"`
	Mode    string         `yaml:"mode"`
	TLS     policyDocument `yaml:"tls"`
	Broker  struct {
		CertificateSANs []string `yaml:"certificate_sans"`
	} `yaml:"broker"`
}

// bundleDocument is bundle/bundle.yaml: the domain's identity and the
// policy snapshot.
//
// It exists because a project's root points inside bundle/ and therefore
// cannot see authority.yaml. Without the snapshot a project could not tell a
// domain that never issued peering certificates from one whose badges are
// missing them.
type bundleDocument struct {
	Version int            `yaml:"version"`
	Domain  string         `yaml:"domain"`
	TLS     policyDocument `yaml:"tls"`
}

// brokerSecurityDocument is bundle/broker/broker-auth.yaml: the
// broker's security posture and nothing else.
//
// It names one public key and one boolean. It contains no path, absolute or
// relative — every location comes from the layout package, so a domain
// created on one machine and mounted elsewhere resolves identically without
// editing anything inside it.
type brokerSecurityDocument struct {
	Version       int    `yaml:"version"`
	SystemAccount string `yaml:"system_account"`
	TLS           struct {
		ClientAuthRequired bool `yaml:"client_auth_required"`
	} `yaml:"tls"`
}

// validate checks an authority.yaml as a whole.
func (d *authorityDocument) validate() error {
	var errs []error
	if d.Version != schemaVersion {
		errs = append(errs, fmt.Errorf("version %d is not supported (expected %d)", d.Version, schemaVersion))
	}
	if !layout.ValidName(d.Name) {
		errs = append(errs, fmt.Errorf("name %q must be non-empty and use only letters, digits, '-', or '_'", d.Name))
	}
	if d.Mode != ModeLocal {
		errs = append(errs, fmt.Errorf("mode %q is not supported (expected %q)", d.Mode, ModeLocal))
	}
	if err := validateCertificateSANs(d.Broker.CertificateSANs); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// validateCertificateSANs rejects an empty or malformed SAN list. These
// values are sealed into a certificate signature, so a bad one is not
// repairable in place — it costs a reissue to correct.
func validateCertificateSANs(sans []string) error {
	if len(sans) == 0 {
		return errors.New("broker.certificate_sans must list at least one name")
	}
	for _, san := range sans {
		if strings.TrimSpace(san) != san || san == "" {
			return fmt.Errorf("broker.certificate_sans entry %q must not be empty or padded with spaces", san)
		}
		if net.ParseIP(san) != nil {
			continue
		}
		if strings.ContainsAny(san, `/\ :`) {
			return fmt.Errorf("broker.certificate_sans entry %q is neither a DNS name nor an IP address", san)
		}
	}
	return nil
}

func (d *bundleDocument) validate() error {
	var errs []error
	if d.Version != schemaVersion {
		errs = append(errs, fmt.Errorf("version %d is not supported (expected %d)", d.Version, schemaVersion))
	}
	if !layout.ValidName(d.Domain) {
		errs = append(errs, fmt.Errorf("domain %q must be non-empty and use only letters, digits, '-', or '_'", d.Domain))
	}
	return errors.Join(errs...)
}

func (d *brokerSecurityDocument) validate() error {
	var errs []error
	if d.Version != schemaVersion {
		errs = append(errs, fmt.Errorf("version %d is not supported (expected %d)", d.Version, schemaVersion))
	}
	if d.SystemAccount == "" {
		errs = append(errs, errors.New("system_account is required"))
	} else if strings.ContainsAny(d.SystemAccount, `/\.`) {
		// A public key never contains a path separator. Catching it here
		// keeps the "no paths under bundle/" rule enforced rather than
		// merely stated.
		errs = append(errs, fmt.Errorf("system_account %q looks like a path; it must be a public key", d.SystemAccount))
	}
	return errors.Join(errs...)
}

// marshalDocument renders a document with a leading explanatory comment.
func marshalDocument(header string, doc any) ([]byte, error) {
	body, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode %s: %w", header, err)
	}
	return append([]byte("# "+header+"\n"), body...), nil
}

// decodeStrict reads a YAML document, refusing unknown and duplicate fields
// so a typo in a security-relevant file fails loudly instead of silently
// taking a default.
func decodeStrict(path string, out any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return nil
}
