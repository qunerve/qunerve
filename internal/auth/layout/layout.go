package layout

import (
	"fmt"
	"path/filepath"
	"regexp"
)

// File modes for everything this layout describes. Directories are
// owner-only and secret files owner-read/write; a domain is one operator's
// material, and nothing in it is meant to be group- or world-readable.
//
// These are a floor, not a boundary. They separate a domain from other users
// on the host; they do not separate one sidecar's badge from another's when
// both run as the same user.
const (
	DirMode        = 0o700
	SecretFileMode = 0o600
	// PublicFileMode is for material that is already public — CA
	// certificates, the badge verifier, account JWTs. Kept narrow anyway:
	// nothing here benefits from being world-readable.
	PublicFileMode = 0o600
)

// Kind is a badge kind. It is defined here because it names an on-disk
// directory: badges/sidecar/ and badges/operator/.
type Kind string

const (
	KindSidecar  Kind = "sidecar"
	KindOperator Kind = "operator"
)

// Valid reports whether k is a kind this layout has a directory for.
func (k Kind) Valid() bool { return k == KindSidecar || k == KindOperator }

func (k Kind) String() string { return string(k) }

// badgeExt is the extension for a badge file: badges/<kind>/<name>.badge.
const badgeExt = ".badge"

// nameRE is the accepted form of an actor name. It is deliberately narrow:
// these names become path elements, so anything that could traverse a
// directory or collide across cases is refused before a path is built.
var nameRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ValidName reports whether name may be used as an actor or domain name.
func ValidName(name string) bool {
	return name != "" && len(name) <= 64 && nameRE.MatchString(name)
}

// Domain is the root of an auth domain: the tree `qunerve auth new` creates,
// holding both the authority and the consumable bundle subtree.
type Domain struct{ root string }

// NewDomain returns the layout rooted at dir.
func NewDomain(dir string) Domain { return Domain{root: dir} }

// Root is the domain directory itself.
func (d Domain) Root() string { return d.root }

// AuthorityYAML is the domain's own metadata and TLS issuance policy: the
// declaration an administrator may prepare before first issuance, and the
// record this layout validates issued material against afterward.
func (d Domain) AuthorityYAML() string { return filepath.Join(d.root, "authority.yaml") }

// GitIgnore keeps generated material out of source control.
func (d Domain) GitIgnore() string { return filepath.Join(d.root, ".gitignore") }

// Authority is the signing material. No project-side code resolves this.
func (d Domain) Authority() Authority { return Authority{dir: filepath.Join(d.root, "authority")} }

// Bundle is the only subtree a project reads: the complete authority-issued
// package a runtime consumes, not merely a set of credentials.
func (d Domain) Bundle() Bundle {
	return Bundle{dir: filepath.Join(d.root, "bundle")}
}

// Authority holds identity-creating key material.
type Authority struct{ dir string }

func (a Authority) Dir() string             { return a.dir }
func (a Authority) CACert() string          { return filepath.Join(a.dir, "ca.pem") }
func (a Authority) CAKey() string           { return filepath.Join(a.dir, "ca-key.pem") }
func (a Authority) PeeringCACert() string   { return filepath.Join(a.dir, "peering-ca.pem") }
func (a Authority) PeeringCAKey() string    { return filepath.Join(a.dir, "peering-ca-key.pem") }
func (a Authority) AccountSeed() string     { return filepath.Join(a.dir, "account.seed") }
func (a Authority) BadgeSigningKey() string { return filepath.Join(a.dir, "badge-signing.key") }
func (a Authority) BadgeSigningPub() string { return filepath.Join(a.dir, "badge-signing.pub") }

// OperatorSeed is recovery material. It signs account and system-account
// JWTs once, at creation, and no command reads it afterwards — but losing it
// makes those signatures unreproducible, so it is persisted rather than
// discarded.
func (a Authority) OperatorSeed() string { return filepath.Join(a.dir, "operator.seed") }

// Bundle is the consumable subtree: everything a project may read, and
// the only thing delivered to a production host.
type Bundle struct{ dir string }

// NewBundle returns the layout of a bundle subtree rooted at dir.
// A project binds to this path directly, so it may be a mount with no domain
// directory around it.
func NewBundle(dir string) Bundle { return Bundle{dir: dir} }

func (d Bundle) Dir() string { return d.dir }

// BundleYAML carries the domain identity and the TLS-issuance-policy
// snapshot a project checks its badges against.
func (d Bundle) BundleYAML() string { return filepath.Join(d.dir, "bundle.yaml") }

// Trust anchors. All three are public keys or certificates.
func (d Bundle) TrustDir() string { return filepath.Join(d.dir, "trust") }
func (d Bundle) TrustCA() string  { return filepath.Join(d.TrustDir(), "ca.pem") }
func (d Bundle) TrustPeeringCA() string {
	return filepath.Join(d.TrustDir(), "peering-ca.pem")
}
func (d Bundle) TrustBadgeSigningPub() string {
	return filepath.Join(d.TrustDir(), "badge-signing.pub")
}

// Bootstrap material: the provisioning credential and, when the domain's
// policy requires client certificates, its keypair.
func (d Bundle) BootstrapDir() string { return filepath.Join(d.dir, "bootstrap") }
func (d Bundle) BootstrapCreds() string {
	return filepath.Join(d.BootstrapDir(), "bootstrap.creds")
}

// BootstrapKeypair exists only when tls.broker.client_auth_required is true.
// Its presence is checked against the policy rather than assumed.
func (d Bundle) BootstrapKeypair() Keypair {
	return Keypair{dir: filepath.Join(d.BootstrapDir(), "keypair"), leaf: "client"}
}

// BadgesDir is the parent of both kinds' directories.
func (d Bundle) BadgesDir() string { return filepath.Join(d.dir, "badges") }

// BadgeKindDir is where badges of one kind live.
func (d Bundle) BadgeKindDir(k Kind) (string, error) {
	if !k.Valid() {
		return "", fmt.Errorf("layout: unknown badge kind %q", k)
	}
	return filepath.Join(d.BadgesDir(), string(k)), nil
}

// Badge is one actor's badge. The name is validated before it becomes a path
// element, so a crafted name cannot escape the badge directory.
func (d Bundle) Badge(k Kind, name string) (string, error) {
	dir, err := d.BadgeKindDir(k)
	if err != nil {
		return "", err
	}
	if !ValidName(name) {
		return "", fmt.Errorf("layout: invalid %s name %q: use letters, digits, '-', or '_'", k, name)
	}
	return filepath.Join(dir, name+badgeExt), nil
}

// BadgeName recovers the actor name from a badge filename, reporting whether
// the file is a badge at all. Used when listing a directory rather than
// resolving a known name.
func BadgeName(filename string) (string, bool) {
	ext := filepath.Ext(filename)
	if ext != badgeExt {
		return "", false
	}
	name := filename[:len(filename)-len(ext)]
	if !ValidName(name) {
		return "", false
	}
	return name, true
}

// Broker material.
func (d Bundle) BrokerDir() string { return filepath.Join(d.dir, "broker") }
func (d Bundle) BrokerAuthYAML() string {
	return filepath.Join(d.BrokerDir(), "broker-auth.yaml")
}
func (d Bundle) BrokerOperatorJWT() string {
	return filepath.Join(d.BrokerDir(), "operator.jwt")
}
func (d Bundle) BrokerAccountsDir() string { return filepath.Join(d.BrokerDir(), "accounts") }

// BrokerAccountJWT is an account JWT, named by its own public key as the
// NATS full-directory resolver expects.
func (d Bundle) BrokerAccountJWT(publicKey string) (string, error) {
	if !ValidName(publicKey) {
		return "", fmt.Errorf("layout: invalid account public key %q", publicKey)
	}
	return filepath.Join(d.BrokerAccountsDir(), publicKey+".jwt"), nil
}

// BrokerKeypair is the broker's server certificate and key. They live in a
// directory so auth certificate reissue can swap the pair with directory
// renames, which cannot leave a certificate and key that disagree.
func (d Bundle) BrokerKeypair() Keypair {
	return Keypair{dir: filepath.Join(d.BrokerDir(), "keypair"), leaf: "server"}
}

// BrokerKeypairStaged is where a reissue writes the new pair before
// promoting it. It is never trusted or promoted after a crash — a partial
// staged directory is discarded.
func (d Bundle) BrokerKeypairStaged() Keypair {
	return Keypair{dir: filepath.Join(d.BrokerDir(), "keypair.staged"), leaf: "server"}
}

// BrokerKeypairPrevious holds the outgoing pair during a swap. Finding it
// without a live keypair means a reissue was interrupted and is recoverable.
func (d Bundle) BrokerKeypairPrevious() Keypair {
	return Keypair{dir: filepath.Join(d.BrokerDir(), "keypair.previous"), leaf: "server"}
}

// Keypair is a certificate and its private key held together in one
// directory, so they can only ever be replaced as a unit.
type Keypair struct {
	dir  string
	leaf string
}

func (k Keypair) Dir() string  { return k.dir }
func (k Keypair) Cert() string { return filepath.Join(k.dir, k.leaf+"-cert.pem") }
func (k Keypair) Key() string  { return filepath.Join(k.dir, k.leaf+"-key.pem") }
