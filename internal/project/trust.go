package project

import (
	"errors"
	"fmt"
	"os"

	"github.com/nats-io/jwt/v2"

	"github.com/qunerve/qunerve/internal/security/layout"
)

// ErrTrustMismatch reports broker material that does not agree with
// itself: a posture naming an account the operator does not, or a
// client-auth requirement disagreeing with what the domain issued this
// deployment under. Every case means the delivered tree was edited or
// assembled from more than one domain, and is refused rather than trusted.
var ErrTrustMismatch = errors.New("security material is inconsistent")

// brokerPostureDocument is deployment/broker/broker-security.yaml: a public
// key and a boolean, and nothing else. It names no path — every artifact
// location comes from the layout package.
type brokerPostureDocument struct {
	Version       int    `yaml:"version"`
	SystemAccount string `yaml:"system_account"`
	TLS           struct {
		ClientAuthRequired bool `yaml:"client_auth_required"`
	} `yaml:"tls"`
}

// BrokerPosture is broker-security.yaml's cross-checked content, carried on
// Resolved so a consumer that needs it — rendering an effective broker
// configuration, for instance — never has to re-open and re-decode the
// file itself, trusting a second, unverified read of the same
// security-relevant document Load already checked.
type BrokerPosture struct {
	SystemAccount string
	// DeploymentAccount is the second account every domain carries beside
	// the system account — the one that actually owns application
	// JetStream data (QUNERVE_EVENTS, qunerve-state, qunerve-routes,
	// qunerve-control) and the credentials issued under it. It is not
	// named anywhere in broker-security.yaml; it is found and verified by
	// scanning broker/accounts/ for the one entry that is not the system
	// account (findAndVerifyDeploymentAccount), the same way
	// internal/security/workspace's own findDeploymentAccount and this
	// package's bind.go's validateAccountJWTs already do.
	DeploymentAccount  string
	ClientAuthRequired bool
}

// verifyBrokerPosture loads broker-security.yaml and cross-checks it against
// operator-signed material and the policy snapshot rather than trusting what
// the file asserts about itself.
// Returns the verified posture so the caller can carry it forward instead
// of re-decoding the file later.
func verifyBrokerPosture(dep layout.Deployment, expectedClientAuth bool) (BrokerPosture, error) {
	var posture brokerPostureDocument
	if err := decodeStrict(dep.BrokerSecurityYAML(), &posture); err != nil {
		return BrokerPosture{}, fmt.Errorf("%s: %w", dep.BrokerSecurityYAML(), err)
	}
	if posture.Version != schemaVersion {
		return BrokerPosture{}, fmt.Errorf("%s: version %d is not supported (expected %d)", dep.BrokerSecurityYAML(), posture.Version, schemaVersion)
	}
	if posture.SystemAccount == "" {
		return BrokerPosture{}, fmt.Errorf("%s: system_account is required", dep.BrokerSecurityYAML())
	}

	// The posture's client-auth claim must match the policy this
	// deployment's badges were issued under. They describe one decision
	// from two angles, so a divergence means the two halves came from
	// different issuances.
	if posture.TLS.ClientAuthRequired != expectedClientAuth {
		return BrokerPosture{}, fmt.Errorf("%w: %s says client_auth_required=%t but this deployment was issued with %t",
			ErrTrustMismatch, dep.BrokerSecurityYAML(), posture.TLS.ClientAuthRequired, expectedClientAuth)
	}

	operatorJWT, err := os.ReadFile(dep.BrokerOperatorJWT())
	if err != nil {
		return BrokerPosture{}, fmt.Errorf("read %s: %w", dep.BrokerOperatorJWT(), err)
	}
	opClaims, err := jwt.DecodeOperatorClaims(string(operatorJWT))
	if err != nil {
		return BrokerPosture{}, fmt.Errorf("%s: %w", dep.BrokerOperatorJWT(), err)
	}
	if opClaims.SystemAccount != posture.SystemAccount {
		return BrokerPosture{}, fmt.Errorf("%w: %s names system account %s, but the operator JWT names %s",
			ErrTrustMismatch, dep.BrokerSecurityYAML(), posture.SystemAccount, opClaims.SystemAccount)
	}

	acctPath, err := dep.BrokerAccountJWT(posture.SystemAccount)
	if err != nil {
		return BrokerPosture{}, err
	}
	acctJWT, err := os.ReadFile(acctPath)
	if err != nil {
		return BrokerPosture{}, fmt.Errorf("%w: system account JWT %s is missing: %v", ErrTrustMismatch, acctPath, err)
	}
	acctClaims, err := jwt.DecodeAccountClaims(string(acctJWT))
	if err != nil {
		return BrokerPosture{}, fmt.Errorf("%s: %w", acctPath, err)
	}
	if acctClaims.Subject != posture.SystemAccount {
		return BrokerPosture{}, fmt.Errorf("%w: account JWT filed as %s describes account %s",
			ErrTrustMismatch, posture.SystemAccount, acctClaims.Subject)
	}
	// The filename and subject can agree while the account still belongs to
	// a different domain: nothing stops a foreign account, issued by a
	// foreign operator, from being filed under this deployment's expected
	// name. Only the issuer says whose operator actually signed it.
	if acctClaims.Issuer != opClaims.Subject {
		return BrokerPosture{}, fmt.Errorf("%w: system account %s was issued by operator %s, but this deployment's operator is %s; "+
			"the account belongs to a different security domain",
			ErrTrustMismatch, acctClaims.Subject, acctClaims.Issuer, opClaims.Subject)
	}

	deploymentAccount, err := findAndVerifyDeploymentAccount(dep, posture.SystemAccount, opClaims.Subject)
	if err != nil {
		return BrokerPosture{}, err
	}

	return BrokerPosture{
		SystemAccount:      posture.SystemAccount,
		DeploymentAccount:  deploymentAccount,
		ClientAuthRequired: posture.TLS.ClientAuthRequired,
	}, nil
}

// findAndVerifyDeploymentAccount locates the one account JWT under
// broker/accounts/ that is not the system account — the deployment
// account that actually owns application JetStream data and issued
// credentials — and verifies it the same way the system account above
// was verified: filename matches subject, and the operator that issued
// it is this deployment's own operator. A domain carries exactly two
// accounts; broker-security.yaml names only the system account, so the
// deployment account is found by scanning rather than by a second name
// to keep in step. Mirrors internal/security/workspace's own
// findDeploymentAccount and this package's bind.go's validateAccountJWTs,
// duplicated here rather than imported since workspace holds the
// authority and is closed to this package, and bind.go's own version
// returns only an error, not the account's public key this caller needs.
func findAndVerifyDeploymentAccount(dep layout.Deployment, systemAccount, operatorSubject string) (string, error) {
	dir := dep.BrokerAccountsDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", dir, err)
	}

	var found string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		publicKey, ok := accountJWTName(entry.Name())
		if !ok {
			return "", fmt.Errorf("%w: %s is not an account JWT", ErrTrustMismatch, entry.Name())
		}
		if publicKey == systemAccount {
			continue
		}
		claims, err := decodeVerifiedAccountJWT(dep, publicKey, operatorSubject)
		if err != nil {
			return "", err
		}
		if found != "" {
			return "", fmt.Errorf("%w: %s holds more than one deployment account (%s and %s); a deployment serves exactly one",
				ErrTrustMismatch, dir, found, claims.Subject)
		}
		found = claims.Subject
	}
	if found == "" {
		return "", fmt.Errorf("%w: no deployment account JWT beside the system account in %s", ErrTrustMismatch, dir)
	}
	return found, nil
}

// verifyBootstrapKeypairPresence confirms bootstrap/keypair/ exists exactly
// when the policy requires client authentication — both a missing one and
// an unexpected one mean the delivered tree disagrees with the policy it
// claims to have been issued under.
func verifyBootstrapKeypairPresence(dep layout.Deployment, clientAuthRequired bool) error {
	exists, err := dirExists(dep.BootstrapKeypair().Dir())
	if err != nil {
		return err
	}
	switch {
	case clientAuthRequired && !exists:
		return fmt.Errorf("%w: %s is missing, but this deployment requires client authentication",
			ErrTrustMismatch, dep.BootstrapKeypair().Dir())
	case !clientAuthRequired && exists:
		return fmt.Errorf("%w: %s is present, but this deployment does not require client authentication",
			ErrTrustMismatch, dep.BootstrapKeypair().Dir())
	}
	return nil
}

// dirExists reports whether dir exists and is a directory, treating any
// Stat error other than "does not exist" as a hard failure rather than
// silently folding it into "absent".
func dirExists(dir string) (bool, error) {
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("inspect %s: %w", dir, err)
	case !info.IsDir():
		return false, fmt.Errorf("%s exists but is not a directory", dir)
	}
	return true, nil
}
