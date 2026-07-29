package project

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/nats-io/jwt/v2"

	"github.com/qunerve/qunerve/internal/auth/layout"
)

// ResolveAuthArg accepts either an auth-domain root or a delivered
// deployment root. authArg is resolved to an absolute path
// against invocationDir — never the project directory, which may differ —
// and then told apart by two mutually exclusive markers: a path containing
// config.yaml is an auth domain's root and is descended into its
// deployment/ subtree; a path containing deployment.yaml is a deployment
// root and is used directly. A path with both, or neither, no longer says
// on its own which kind of directory it is, and is rejected.
//
// argWasAbsolute reports whether authArg was already absolute, which
// RebaseRoot needs to decide how the resolved root is stored.
func ResolveAuthArg(invocationDir, authArg string) (deploymentRoot string, argWasAbsolute bool, err error) {
	if authArg == "" {
		return "", false, errors.New("an auth argument is required")
	}
	argWasAbsolute = filepath.IsAbs(authArg)
	abs := authArg
	if !argWasAbsolute {
		abs = filepath.Join(invocationDir, authArg)
	}
	abs, err = filepath.Abs(abs)
	if err != nil {
		return "", false, fmt.Errorf("auth argument %s: %w", authArg, err)
	}

	hasConfigYAML, err := fileExists(filepath.Join(abs, "config.yaml"))
	if err != nil {
		return "", false, err
	}
	hasDeploymentYAML, err := fileExists(filepath.Join(abs, "deployment.yaml"))
	if err != nil {
		return "", false, err
	}
	switch {
	case hasConfigYAML && hasDeploymentYAML:
		return "", false, fmt.Errorf("auth argument %s contains both config.yaml and deployment.yaml; "+
			"an auth domain root and a deployment root can never be the same directory", authArg)
	case hasConfigYAML:
		deploymentRoot = filepath.Join(abs, "deployment")
	case hasDeploymentYAML:
		deploymentRoot = abs
	default:
		return "", false, fmt.Errorf("auth argument %s contains neither config.yaml (an auth domain root) "+
			"nor deployment.yaml (a deployment root)", authArg)
	}

	if err := validateDeploymentRoot(deploymentRoot); err != nil {
		return "", false, fmt.Errorf("auth argument %s: %w", authArg, err)
	}
	return deploymentRoot, argWasAbsolute, nil
}

// validateDeploymentRoot checks the complete delivered auth layout before
// anything is written and is shared by project creation and auth configuration through ResolveAuthArg.
// It has two halves. The first is structural: every required artifact is
// present. BrokerScope resolution deliberately
// does not read all of these — it never opens server-key.pem, and it has
// no reason to read bootstrap.creds or a badge directory it isn't
// resolving — so a tree missing one of them would otherwise pass both
// commands and only fail later, confusingly, in whatever command first
// needed the missing piece. project creation and auth configuration are the one
// moment a project commits to an auth argument, so an incomplete tree
// is refused here instead. The second half is the same cross-signed
// verification Load performs for BrokerScope; both project creation and auth configuration
// run it as the final proof that the project they produce starts.
func validateDeploymentRoot(deploymentRoot string) error {
	var snapshot deploymentYAMLDocument
	path := filepath.Join(deploymentRoot, "deployment.yaml")
	if err := decodeStrict(path, &snapshot); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if snapshot.Version != schemaVersion {
		return fmt.Errorf("%s: version %d is not supported (expected %d)", path, snapshot.Version, schemaVersion)
	}
	return validateDeploymentLayout(deploymentRoot, snapshot.TLS.decode())
}

// validateDeploymentLayout is the structural half of validateDeploymentRoot:
// a presence sweep of every artifact in the delivered deployment tree, given
// the TLS issuance policy already decoded from
// deployment.yaml. Content, signatures, and certificate chains are Load's
// job, run separately — but *type* is checked here: a required artifact
// must be a regular file (or, for the badge directories, a real
// directory), not a directory or symlink standing in for one. A directory
// named server-key.pem or bootstrap.creds would otherwise satisfy a bare
// existence check while holding nothing usable.
func validateDeploymentLayout(deploymentRoot string, policy tlsPolicy) error {
	dep := layout.NewDeployment(deploymentRoot)

	requiredFiles := []string{
		dep.TrustCA(),
		dep.TrustPeeringCA(),
		dep.TrustBadgeSigningPub(),
		dep.BootstrapCreds(),
		dep.BrokerKeypair().Cert(),
		dep.BrokerKeypair().Key(),
		dep.BrokerOperatorJWT(),
		dep.BrokerAuthYAML(),
	}
	if policy.ClientAuthRequired {
		kp := dep.BootstrapKeypair()
		requiredFiles = append(requiredFiles, kp.Cert(), kp.Key())
	}
	for _, path := range requiredFiles {
		isRegular, err := regularFileExists(path)
		if err != nil {
			return err
		}
		if !isRegular {
			return fmt.Errorf("%s: required artifact is missing or not a regular file", path)
		}
	}

	for _, kind := range []layout.Kind{layout.KindSidecar, layout.KindOperator} {
		dir, err := dep.BadgeKindDir(kind)
		if err != nil {
			return err
		}
		isDir, err := regularDirExists(dir)
		if err != nil {
			return err
		}
		if !isDir {
			return fmt.Errorf("%s: required badge directory is missing or not a directory", dir)
		}
	}

	return validateAccountJWTs(dep)
}

// regularFileExists reports whether path exists and is a regular file —
// not a directory, and not a symlink to one elsewhere — without opening
// it. lstat is used deliberately instead of stat: a required artifact must
// be the file itself, sitting in the tree, not a symlink pointing
// somewhere else that happens to also look right.
func regularFileExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("inspect %s: %w", path, err)
	}
	return info.Mode().IsRegular(), nil
}

// regularDirExists is regularFileExists's counterpart for a directory: it
// must be a real directory, not a symlink to one.
func regularDirExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("inspect %s: %w", path, err)
	}
	return info.IsDir(), nil
}

// validateAccountJWTs confirms broker/accounts/ holds exactly what a real
// domain writes: one system account JWT and one deployment account JWT,
// each filed under its own subject, issued by this deployment's operator,
// and — for the deployment account — carrying the JetStream limits it was
// created with. This duplicates internal/auth/workspace's own
// findDeploymentAccount and decodeAccountAt rather than importing them:
// workspace holds the authority and is closed to this package.
func validateAccountJWTs(dep layout.Deployment) error {
	operatorPath := dep.BrokerOperatorJWT()
	operatorJWT, err := os.ReadFile(operatorPath)
	if err != nil {
		return fmt.Errorf("%s: %w", operatorPath, err)
	}
	opClaims, err := jwt.DecodeOperatorClaims(string(operatorJWT))
	if err != nil {
		return fmt.Errorf("%s: %w", operatorPath, err)
	}
	if opClaims.SystemAccount == "" {
		return fmt.Errorf("%s: names no system account", operatorPath)
	}

	dir := dep.BrokerAccountsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}

	var deploymentAccount *jwt.AccountClaims
	sawSystemAccount := false
	for _, entry := range entries {
		if entry.IsDir() {
			return fmt.Errorf("%s: %s is a directory, not an account JWT", dir, entry.Name())
		}
		publicKey, ok := accountJWTName(entry.Name())
		if !ok {
			return fmt.Errorf("%s: %s is not an account JWT", dir, entry.Name())
		}
		claims, err := decodeVerifiedAccountJWT(dep, publicKey, opClaims.Subject)
		if err != nil {
			return err
		}
		if publicKey == opClaims.SystemAccount {
			sawSystemAccount = true
			continue
		}
		if deploymentAccount != nil {
			return fmt.Errorf("%s: holds more than one deployment account (%s and %s); a deployment serves exactly one",
				dir, deploymentAccount.Subject, claims.Subject)
		}
		deploymentAccount = claims
	}
	if !sawSystemAccount {
		return fmt.Errorf("%s: system account %s is missing", dir, opClaims.SystemAccount)
	}
	if deploymentAccount == nil {
		return fmt.Errorf("%s: no deployment account JWT beside the system account", dir)
	}
	if deploymentAccount.Limits.JetStreamLimits.DiskStorage == 0 && deploymentAccount.Limits.JetStreamLimits.MemoryStorage == 0 {
		return fmt.Errorf("%s: deployment account %s has no JetStream storage limits", dir, deploymentAccount.Subject)
	}
	return nil
}

// accountJWTName recovers an account public key from a JWT filename,
// mirroring internal/auth/workspace's own accountName.
func accountJWTName(filename string) (string, bool) {
	const ext = ".jwt"
	if len(filename) <= len(ext) || filename[len(filename)-len(ext):] != ext {
		return "", false
	}
	name := filename[:len(filename)-len(ext)]
	if !layout.ValidName(name) {
		return "", false
	}
	return name, true
}

// decodeVerifiedAccountJWT reads the account JWT filed under publicKey and
// confirms both that the file's name matches the subject inside it and
// that this deployment's operator issued it — the same two checks
// verifyBrokerPosture already runs for the system account specifically,
// generalized here to whichever account is being read.
func decodeVerifiedAccountJWT(dep layout.Deployment, publicKey, operatorSubject string) (*jwt.AccountClaims, error) {
	path, err := dep.BrokerAccountJWT(publicKey)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	claims, err := jwt.DecodeAccountClaims(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if claims.Subject != publicKey {
		return nil, fmt.Errorf("%s: account JWT filed as %s describes account %s", path, publicKey, claims.Subject)
	}
	if claims.Issuer != operatorSubject {
		return nil, fmt.Errorf("%s: issued by operator %s, but this deployment's operator is %s",
			path, claims.Issuer, operatorSubject)
	}
	return claims, nil
}

// RebaseRoot computes the value auth.yaml's root field should store,
// resolving the auth argument against the invocation directory but storing
// root relative to the project root. Writing the
// argument through unchanged produces a binding that only resolves from
// the directory it happened to be written in.
//
// An absolute auth argument is stored absolute: the caller named an
// exact location — typically a mounted deployment/ tree in production —
// and that intent is kept rather than rewritten. A relative one is rebased
// onto projectDir, so the stored path still resolves after the project is
// moved or reached from a different working directory.
func RebaseRoot(projectDir, deploymentRoot string, argWasAbsolute bool) (string, error) {
	if argWasAbsolute {
		return deploymentRoot, nil
	}
	rel, err := filepath.Rel(projectDir, deploymentRoot)
	if err != nil {
		return "", fmt.Errorf("rebase %s onto %s: %w", deploymentRoot, projectDir, err)
	}
	return rel, nil
}

// marshalBinding encodes auth.yaml's three fields.
func marshalBinding(domain, root string) ([]byte, error) {
	b := Binding{Version: schemaVersion, Domain: domain, Root: root}
	return marshalDocument("auth.yaml", &b)
}
