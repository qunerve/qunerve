package workspace

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/qunerve/qunerve/internal/security/identity"
	"github.com/qunerve/qunerve/internal/security/layout"
)

// gitIgnoreBody keeps every generated artifact out of source control. A
// domain is secret material; the only thing worth tracking is the rule that
// keeps it untracked.
const gitIgnoreBody = "# A security domain is secret material. Ignore all of it.\n*\n!.gitignore\n"

// CreateOptions configures Create. Everything here describes the domain
// itself — nothing names a deployment, a broker URL, or a project.
type CreateOptions struct {
	// Name is the domain's stable identity, echoed into security.yaml and
	// the deployment snapshot.
	Name string
	// Root is where the domain is created. It must not already exist.
	Root string
	// Policy is the immutable TLS issuance policy.
	Policy Policy
	// CertificateSANs are the names this authority will vouch for. Empty
	// means DefaultCertificateSANs.
	CertificateSANs []string
}

// Create generates a complete security domain at opts.Root.
//
// The whole tree is built in a temporary sibling directory, validated by
// reading it back, and then published with a single rename. A failure at any
// point therefore leaves either nothing or a complete domain — never a
// half-built authority that a later command might mistake for a usable one.
func Create(opts CreateOptions) error {
	if !layout.ValidName(opts.Name) {
		return fmt.Errorf("security domain name %q must be non-empty and use only letters, digits, '-', or '_'", opts.Name)
	}
	sans := opts.CertificateSANs
	if len(sans) == 0 {
		sans = DefaultCertificateSANs()
	}
	if err := validateCertificateSANs(sans); err != nil {
		return err
	}
	if err := checkTarget(opts.Root); err != nil {
		return err
	}

	staging, err := os.MkdirTemp(filepath.Dir(opts.Root), "."+filepath.Base(opts.Root)+".staging-")
	if err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	// Until the rename succeeds, the staging tree is garbage. Removing it on
	// every failure path is what keeps a partial authority from surviving.
	published := false
	defer func() {
		if !published {
			os.RemoveAll(staging)
		}
	}()
	if err := os.Chmod(staging, layout.DirMode); err != nil {
		return fmt.Errorf("restrict staging directory: %w", err)
	}

	authority, err := identity.NewAuthority()
	if err != nil {
		return err
	}
	if err := writeDomain(layout.NewDomain(staging), authority, opts.Name, opts.Policy, sans); err != nil {
		return err
	}
	// Read the staged tree back through the same code a consumer uses. A
	// domain that cannot be opened is not published.
	if err := validateStaged(staging, opts.Name, opts.Policy); err != nil {
		return fmt.Errorf("validate new security domain: %w", err)
	}
	if err := syncDir(staging); err != nil {
		return err
	}
	if err := os.Rename(staging, opts.Root); err != nil {
		return fmt.Errorf("publish security domain: %w", err)
	}
	published = true
	return syncDir(filepath.Dir(opts.Root))
}

// checkTarget refuses any existing output path, and modifies nothing.
//
// The command never adopts, repairs, or overwrites an authority. That extends
// to an apparently empty directory: emptiness is a snapshot, not a guarantee,
// and a path an operator has already prepared — a mount point, a directory
// with an ACL, a target another process is populating — is not this command's
// to remove. Refusing costs one `rmdir`; guessing wrong destroys something
// nobody asked to have destroyed.
func checkTarget(root string) error {
	if root == "" {
		return errors.New("security domain output path is required")
	}
	info, err := os.Lstat(root)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("inspect %s: %w", root, err)
	case info.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%s is a symlink; refusing to create a security domain through it", root)
	case !info.IsDir():
		return fmt.Errorf("%s already exists and is not a directory", root)
	}

	entries, err := os.ReadDir(root)
	if err != nil {
		return fmt.Errorf("inspect %s: %w", root, err)
	}
	if len(entries) > 0 {
		return fmt.Errorf("%s already exists and is not empty; a security domain is never created over existing files", root)
	}
	return fmt.Errorf("%s already exists; a security domain is created at a new path only. "+
		"Remove it yourself if it is not wanted, or pass --output with a path that does not exist", root)
}

// writeDomain lays down every file of a domain into an already-created root.
func writeDomain(dom layout.Domain, a *identity.Authority, name string, policy Policy, sans []string) error {
	if err := writeAuthority(dom.Authority(), a); err != nil {
		return err
	}
	if err := writeDeployment(dom.Deployment(), a, name, policy, sans); err != nil {
		return err
	}

	sec := securityDocument{Version: schemaVersion, Name: name, Mode: ModeLocal, TLS: encodePolicy(policy)}
	sec.Broker.CertificateSANs = sans
	body, err := marshalDocument(name+"/security.yaml", &sec)
	if err != nil {
		return err
	}
	if err := writeFile(dom.SecurityYAML(), body, layout.PublicFileMode); err != nil {
		return err
	}
	return writeFile(dom.GitIgnore(), []byte(gitIgnoreBody), layout.PublicFileMode)
}

// writeAuthority persists the signing material. Everything here is secret,
// including operator.seed — which no command reads after creation, but whose
// loss would make the account and system-account signatures unreproducible.
func writeAuthority(auth layout.Authority, a *identity.Authority) error {
	if err := os.MkdirAll(auth.Dir(), layout.DirMode); err != nil {
		return fmt.Errorf("create authority directory: %w", err)
	}

	brokerCAKey, err := a.BrokerCA.KeyPEM()
	if err != nil {
		return err
	}
	peeringCAKey, err := a.PeeringCA.KeyPEM()
	if err != nil {
		return err
	}
	operatorSeed, err := a.Trust.OperatorSeed()
	if err != nil {
		return err
	}
	accountSeed, err := a.Trust.AccountSeed()
	if err != nil {
		return err
	}
	signingKey, err := identity.EncodeSigningKey(a.BadgeSigningKey)
	if err != nil {
		return err
	}
	verifier, err := identity.EncodeVerifier(a.BadgeVerifier())
	if err != nil {
		return err
	}

	for _, f := range []struct {
		path string
		data []byte
	}{
		{auth.CACert(), a.BrokerCA.CertPEM},
		{auth.CAKey(), brokerCAKey},
		{auth.PeeringCACert(), a.PeeringCA.CertPEM},
		{auth.PeeringCAKey(), peeringCAKey},
		{auth.OperatorSeed(), operatorSeed},
		{auth.AccountSeed(), accountSeed},
		{auth.BadgeSigningKey(), signingKey},
		{auth.BadgeSigningPub(), verifier},
	} {
		if err := writeFile(f.path, f.data, layout.SecretFileMode); err != nil {
			return err
		}
	}
	return syncDir(auth.Dir())
}

// writeDeployment lays down the consumable subtree: trust anchors, the
// bootstrap credential, empty badge directories, and broker material.
func writeDeployment(dep layout.Deployment, a *identity.Authority, name string, policy Policy, sans []string) error {
	verifier, err := identity.EncodeVerifier(a.BadgeVerifier())
	if err != nil {
		return err
	}
	if err := mkdirAll(dep.Dir(), dep.TrustDir(), dep.BootstrapDir(), dep.BadgesDir(), dep.BrokerDir(), dep.BrokerAccountsDir()); err != nil {
		return err
	}
	for _, k := range []layout.Kind{layout.KindSidecar, layout.KindOperator} {
		dir, err := dep.BadgeKindDir(k)
		if err != nil {
			return err
		}
		if err := mkdirAll(dir); err != nil {
			return err
		}
	}

	// Trust anchors: the two CAs a consumer verifies against, and the badge
	// verifier. All public, all separately anchored — a badge never supplies
	// its own verifier.
	for _, f := range []struct {
		path string
		data []byte
	}{
		{dep.TrustCA(), a.BrokerCA.CertPEM},
		{dep.TrustPeeringCA(), a.PeeringCA.CertPEM},
		{dep.TrustBadgeSigningPub(), verifier},
	} {
		if err := writeFile(f.path, f.data, layout.PublicFileMode); err != nil {
			return err
		}
	}

	if err := writeBootstrap(dep, a, policy); err != nil {
		return err
	}
	if err := writeBrokerMaterial(dep, a, policy, sans); err != nil {
		return err
	}

	snapshot := deploymentDocument{Version: schemaVersion, Domain: name, TLS: encodePolicy(policy)}
	body, err := marshalDocument("deployment/deployment.yaml", &snapshot)
	if err != nil {
		return err
	}
	if err := writeFile(dep.DeploymentYAML(), body, layout.PublicFileMode); err != nil {
		return err
	}
	return syncDir(dep.Dir())
}

// writeBootstrap persists the provisioning credential and, when the policy
// requires client certificates, its keypair. Both expire with the CA: there
// is no bootstrap reissue, so a ninety-day credential would make the domain
// unrecoverable after ninety days.
func writeBootstrap(dep layout.Deployment, a *identity.Authority, policy Policy) error {
	creds, err := a.IssueBootstrapCredential()
	if err != nil {
		return err
	}
	if err := writeFile(dep.BootstrapCreds(), creds, layout.SecretFileMode); err != nil {
		return err
	}
	if !policy.ClientAuthRequired {
		return nil
	}

	kp := dep.BootstrapKeypair()
	certPEM, keyPEM, err := a.IssueBootstrapClientCertificate()
	if err != nil {
		return err
	}
	if err := mkdirAll(kp.Dir()); err != nil {
		return err
	}
	if err := writeFile(kp.Cert(), certPEM, layout.PublicFileMode); err != nil {
		return err
	}
	if err := writeFile(kp.Key(), keyPEM, layout.SecretFileMode); err != nil {
		return err
	}
	return syncDir(kp.Dir())
}

// writeBrokerMaterial persists what the broker itself needs: its server
// keypair, the NATS trust chain, and the posture file.
func writeBrokerMaterial(dep layout.Deployment, a *identity.Authority, policy Policy, sans []string) error {
	certPEM, keyPEM, err := a.IssueServerCertificate(sans)
	if err != nil {
		return err
	}
	kp := dep.BrokerKeypair()
	if err := mkdirAll(kp.Dir()); err != nil {
		return err
	}
	if err := writeFile(kp.Cert(), certPEM, layout.PublicFileMode); err != nil {
		return err
	}
	if err := writeFile(kp.Key(), keyPEM, layout.SecretFileMode); err != nil {
		return err
	}
	if err := syncDir(kp.Dir()); err != nil {
		return err
	}

	if err := writeFile(dep.BrokerOperatorJWT(), []byte(a.Trust.OperatorJWT), layout.PublicFileMode); err != nil {
		return err
	}
	for _, acct := range []struct{ pub, jwt string }{
		{a.Trust.AccountPublicKey, a.Trust.AccountJWT},
		{a.Trust.SystemAccountPublicKey, a.Trust.SystemAccountJWT},
	} {
		path, err := dep.BrokerAccountJWT(acct.pub)
		if err != nil {
			return err
		}
		if err := writeFile(path, []byte(acct.jwt), layout.PublicFileMode); err != nil {
			return err
		}
	}

	// The posture file: one public key and one boolean. No path of any kind,
	// so this tree resolves identically wherever it is mounted.
	bs := brokerSecurityDocument{Version: schemaVersion, SystemAccount: a.Trust.SystemAccountPublicKey}
	bs.TLS.ClientAuthRequired = policy.ClientAuthRequired
	body, err := marshalDocument("deployment/broker/broker-security.yaml", &bs)
	if err != nil {
		return err
	}
	if err := writeFile(dep.BrokerSecurityYAML(), body, layout.PublicFileMode); err != nil {
		return err
	}
	return syncDir(dep.BrokerDir())
}
