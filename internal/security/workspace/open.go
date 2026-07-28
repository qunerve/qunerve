package workspace

import (
	"errors"
	"fmt"
	"os"

	"github.com/qunerve/qunerve/internal/security/layout"
)

// Domain is an opened security domain: its declared metadata, the policy
// snapshot the deployment subtree was issued under, and the paths of both.
//
// Opening a domain does not load signing material. Commands that need to
// issue something ask for it separately, so reading a domain's shape stays
// cheap and does not touch keys.
type Domain struct {
	Name            string
	Policy          Policy
	CertificateSANs []string

	trust *brokerTrust
	paths layout.Domain
}

// Paths exposes the domain's layout.
func (d *Domain) Paths() layout.Domain { return d.paths }

// AccountPublicKey is the deployment account every identity in this domain is
// issued into, verified against the operator's own claims at open time.
func (d *Domain) AccountPublicKey() string { return d.trust.AccountPublicKey }

// SystemAccountPublicKey is the operator's system account.
func (d *Domain) SystemAccountPublicKey() string { return d.trust.SystemAccountPubKey }

// ErrNotADomain reports a directory that is not a security domain at all,
// as distinct from one that is malformed. Callers use it to tell "you are in
// the wrong directory" from "this domain is broken".
var ErrNotADomain = errors.New("not a security domain")

// ErrPolicyEdited reports that security.yaml's immutable tls block no longer
// matches the snapshot the deployment subtree was issued under.
//
// This is never repaired. Changing the policy would have to rewrite the
// broker posture file, reissue the bootstrap credential, and reissue every
// badge; no command has that blast radius, and a partial attempt would strand
// the domain between two policies with no way to tell which it is in.
var ErrPolicyEdited = errors.New("security domain TLS issuance policy was edited after creation")

// Open reads the domain rooted at dir and verifies that its declaration and
// its issued snapshot still agree.
//
// Every domain-side command starts here. Commands that write refuse on a
// policy mismatch; security status reports it instead, so an operator has one
// command that can still explain what happened.
func Open(dir string) (*Domain, error) {
	paths := layout.NewDomain(dir)

	sec, snapshot, err := loadMetadata(dir, paths)
	if err != nil {
		return nil, err
	}
	declared, issued := sec.TLS.decode(), snapshot.TLS.decode()
	if declared != issued {
		return nil, policyMismatch(dir, declared, issued)
	}

	// broker-security.yaml asserts a system account and a client-auth
	// requirement. Neither is taken on trust: both are cross-checked against
	// operator-signed material and the policy snapshot, so a tampered value
	// fails here rather than becoming a broker pointed at the wrong account.
	trust, err := verifyBrokerTrust(paths.Deployment(), issued)
	if err != nil {
		return nil, err
	}

	return &Domain{
		Name:            sec.Name,
		Policy:          issued,
		CertificateSANs: sec.Broker.CertificateSANs,
		trust:           trust,
		paths:           paths,
	}, nil
}

// OpenForWriting opens the domain and recovers any state left by an
// interrupted certificate reissue before returning.
//
// Recovery is itself a write, so it belongs here and not in Open: every
// command that creates or replaces something — security badge new, security
// badge reissue, security cert reissue — calls this instead of Open, and
// security status calls Open (by way of Diagnose) so its read-only contract
// never does one.
func OpenForWriting(dir string) (*Domain, error) {
	dom, err := Open(dir)
	if err != nil {
		return nil, err
	}
	// Conservative mode: badge new/reissue have no independently-verified
	// broker keypair of their own to fall back on, so an unrepairable state
	// is reported rather than cleared. Only security cert reissue — which
	// calls recoverKeypair itself, in repair mode, from inside swapKeypair —
	// may discard state it cannot verify.
	if err := recoverKeypair(dom.paths.Deployment(), false); err != nil {
		return nil, err
	}
	return dom, nil
}

// loadMetadata reads and validates security.yaml and deployment.yaml without
// judging whether their policies agree — the one thing Open and Diagnose do
// differently, so it is the one thing left to each of them.
func loadMetadata(dir string, paths layout.Domain) (securityDocument, deploymentDocument, error) {
	var sec securityDocument
	if err := decodeStrict(paths.SecurityYAML(), &sec); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sec, deploymentDocument{}, fmt.Errorf("%w: %s has no security.yaml", ErrNotADomain, dir)
		}
		return sec, deploymentDocument{}, err
	}
	if err := sec.validate(); err != nil {
		return sec, deploymentDocument{}, fmt.Errorf("%s: %w", paths.SecurityYAML(), err)
	}

	var snapshot deploymentDocument
	if err := decodeStrict(paths.Deployment().DeploymentYAML(), &snapshot); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sec, snapshot, fmt.Errorf("%w: %s has a security.yaml but no deployment/deployment.yaml", ErrNotADomain, dir)
		}
		return sec, snapshot, err
	}
	if err := snapshot.validate(); err != nil {
		return sec, snapshot, fmt.Errorf("%s: %w", paths.Deployment().DeploymentYAML(), err)
	}

	if snapshot.Domain != sec.Name {
		return sec, snapshot, fmt.Errorf("%s: domain %q does not match security.yaml name %q",
			paths.Deployment().DeploymentYAML(), snapshot.Domain, sec.Name)
	}
	return sec, snapshot, nil
}

// policyMismatch renders the one error an operator cannot fix in place, so it
// says what changed and what the only remedy is rather than just refusing.
func policyMismatch(dir string, declared, issued Policy) error {
	return fmt.Errorf(`%w

  security.yaml declares:  client_auth_required=%t  peering_identities=%t
  issued material carries: client_auth_required=%t  peering_identities=%t

  The tls block is fixed when a domain is created — every badge, the bootstrap
  credential, and the broker posture were all issued under the values above.
  Restore security.yaml to match, or create a new domain (%s) and rebind.`,
		ErrPolicyEdited,
		declared.ClientAuthRequired, declared.PeeringIdentities,
		issued.ClientAuthRequired, issued.PeeringIdentities,
		dir)
}

// validateStaged reads a freshly built domain back through Open and confirms
// every artifact the layout promises is present and correctly permissioned.
//
// Building and checking are deliberately separate: a tree is published only
// if it can be opened by the same code a consumer will use, so a domain that
// would fail on first use never reaches the final path.
func validateStaged(dir, name string, policy Policy) error {
	dom, err := Open(dir)
	if err != nil {
		return err
	}
	if dom.Name != name {
		return fmt.Errorf("staged domain name %q does not match requested %q", dom.Name, name)
	}
	if dom.Policy != policy {
		return errors.New("staged domain policy does not match the requested policy")
	}
	return checkArtifacts(dom)
}

// checkArtifacts confirms the tree matches the normative layout, including
// the parts that are conditional on policy.
func checkArtifacts(d *Domain) error {
	auth := d.paths.Authority()
	dep := d.paths.Deployment()

	secretFiles := []string{
		auth.CACert(), auth.CAKey(),
		auth.PeeringCACert(), auth.PeeringCAKey(),
		auth.OperatorSeed(), auth.AccountSeed(),
		auth.BadgeSigningKey(), auth.BadgeSigningPub(),
		dep.BootstrapCreds(),
		dep.BrokerKeypair().Key(),
	}
	publicFiles := []string{
		dep.TrustCA(), dep.TrustPeeringCA(), dep.TrustBadgeSigningPub(),
		dep.BrokerKeypair().Cert(),
		dep.BrokerOperatorJWT(),
		dep.BrokerSecurityYAML(),
	}

	// Both account JWTs, at the paths their own public keys name. Open has
	// already decoded them and confirmed each subject matches its filename;
	// this confirms the resolver will actually find them where it looks.
	for _, publicKey := range []string{d.trust.AccountPublicKey, d.trust.SystemAccountPubKey} {
		path, err := dep.BrokerAccountJWT(publicKey)
		if err != nil {
			return err
		}
		publicFiles = append(publicFiles, path)
	}
	dirs := []string{
		auth.Dir(), dep.Dir(), dep.TrustDir(), dep.BootstrapDir(),
		dep.BadgesDir(), dep.BrokerDir(), dep.BrokerAccountsDir(),
		dep.BrokerKeypair().Dir(),
	}
	for _, k := range []layout.Kind{layout.KindSidecar, layout.KindOperator} {
		kindDir, err := dep.BadgeKindDir(k)
		if err != nil {
			return err
		}
		dirs = append(dirs, kindDir)
	}

	// bootstrap/keypair/ exists exactly when the policy requires client
	// certificates. Both a missing one and an unexpected one mean the tree
	// disagrees with the policy it claims to have been issued under.
	kp := d.paths.Deployment().BootstrapKeypair()
	if d.Policy.ClientAuthRequired {
		dirs = append(dirs, kp.Dir())
		publicFiles = append(publicFiles, kp.Cert())
		secretFiles = append(secretFiles, kp.Key())
	} else if _, err := os.Stat(kp.Dir()); err == nil {
		return fmt.Errorf("%s exists but this domain does not require client authentication", kp.Dir())
	}

	for _, dir := range dirs {
		if err := checkMode(dir, layout.DirMode, true); err != nil {
			return err
		}
	}
	for _, path := range append(secretFiles, publicFiles...) {
		if err := checkMode(path, layout.SecretFileMode, false); err != nil {
			return err
		}
	}
	return nil
}

// checkMode confirms one entry exists, has the expected type, and is no more
// permissive than intended.
func checkMode(path string, want os.FileMode, wantDir bool) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("security domain is incomplete: %w", err)
	}
	if info.IsDir() != wantDir {
		kind := "a file"
		if wantDir {
			kind = "a directory"
		}
		return fmt.Errorf("%s should be %s", path, kind)
	}
	if got := info.Mode().Perm(); got&^want != 0 {
		return fmt.Errorf("%s has permissions %#o, wider than the required %#o", path, got, want)
	}
	return nil
}
