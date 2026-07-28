package workspace

import (
	"errors"
	"fmt"
	"os"

	"github.com/nats-io/jwt/v2"

	"github.com/qunerve/qunerve/internal/security/layout"
)

// ErrTrustMismatch reports NATS trust material that does not agree with
// itself: a broker posture naming an account the operator does not, an
// account JWT filed under the wrong public key, or a deployment account
// without the JetStream limits it was created with.
//
// Every such case means the tree was edited or assembled from two domains.
// None is repaired — a consumer that accepted one would be trusting material
// no single authority ever issued as a set.
var ErrTrustMismatch = errors.New("security domain trust material is inconsistent")

// brokerTrust is the verified NATS trust chain of a domain.
type brokerTrust struct {
	OperatorSubject     string
	AccountPublicKey    string
	SystemAccountPubKey string
	ClientAuthRequired  bool
}

// verifyBrokerTrust reads broker-security.yaml, the operator JWT, and both
// account JWTs, and cross-checks them against each other and against the
// policy snapshot.
//
// The point is that broker-security.yaml is never trusted for what it
// asserts. It names a system account and a client-auth requirement; both are
// checked against material signed by the operator and against the snapshot
// the deployment subtree was issued under. A tampered value fails here, at
// load, rather than becoming a broker that authenticates against the wrong
// account.
func verifyBrokerTrust(dep layout.Deployment, policy Policy) (*brokerTrust, error) {
	var bs brokerSecurityDocument
	if err := decodeStrict(dep.BrokerSecurityYAML(), &bs); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s is missing", ErrNotADomain, dep.BrokerSecurityYAML())
		}
		return nil, err
	}
	if err := bs.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", dep.BrokerSecurityYAML(), err)
	}

	// The posture's client-auth claim must match the policy the subtree was
	// issued under. They describe one decision from two angles — what the
	// broker demands, and what the badges carry — so a divergence means the
	// two halves came from different domains.
	if bs.TLS.ClientAuthRequired != policy.ClientAuthRequired {
		return nil, fmt.Errorf("%w: %s says client_auth_required=%t but deployment.yaml was issued with %t",
			ErrTrustMismatch, dep.BrokerSecurityYAML(), bs.TLS.ClientAuthRequired, policy.ClientAuthRequired)
	}

	operator, err := decodeOperator(dep.BrokerOperatorJWT())
	if err != nil {
		return nil, err
	}
	// The operator names its own system account. broker-security.yaml must
	// agree with the signed claim, not merely hold a plausible key.
	if operator.SystemAccount != bs.SystemAccount {
		return nil, fmt.Errorf("%w: %s names system account %s, but the operator JWT names %s",
			ErrTrustMismatch, dep.BrokerSecurityYAML(), bs.SystemAccount, operator.SystemAccount)
	}

	system, err := decodeAccountAt(dep, bs.SystemAccount, operator.Subject)
	if err != nil {
		return nil, err
	}
	deployment, err := findDeploymentAccount(dep, bs.SystemAccount, operator.Subject)
	if err != nil {
		return nil, err
	}

	// The deployment account carries the JetStream limits it was created
	// with. Without them the broker starts and then fails to provision, far
	// from the cause.
	if deployment.Limits.JetStreamLimits.DiskStorage == 0 && deployment.Limits.JetStreamLimits.MemoryStorage == 0 {
		return nil, fmt.Errorf("%w: deployment account %s has no JetStream storage limits",
			ErrTrustMismatch, deployment.Subject)
	}

	return &brokerTrust{
		OperatorSubject:     operator.Subject,
		AccountPublicKey:    deployment.Subject,
		SystemAccountPubKey: system.Subject,
		ClientAuthRequired:  bs.TLS.ClientAuthRequired,
	}, nil
}

// decodeOperator reads and decodes the operator JWT.
func decodeOperator(path string) (*jwt.OperatorClaims, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s is missing", ErrNotADomain, path)
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	claims, err := jwt.DecodeOperatorClaims(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if claims.SystemAccount == "" {
		return nil, fmt.Errorf("%w: operator JWT names no system account", ErrTrustMismatch)
	}
	return claims, nil
}

// decodeAccountAt reads the account JWT filed under publicKey and confirms
// both that the file's name matches the subject inside it and that the
// current operator issued it.
//
// The filename check catches a JWT the resolver would serve for an account it
// does not describe. The issuer check catches something subtler: an account
// from a different domain, dropped in under a filename that matches its own
// subject and carrying every limit a real one has. Nothing about the file
// itself is wrong — it is simply not ours, and only its issuer says so.
// Without this check that tree opens cleanly and NATS rejects the account at
// runtime, far from the cause.
func decodeAccountAt(dep layout.Deployment, publicKey, operatorSubject string) (*jwt.AccountClaims, error) {
	path, err := dep.BrokerAccountJWT(publicKey)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: account JWT %s is missing", ErrTrustMismatch, path)
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	claims, err := jwt.DecodeAccountClaims(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if claims.Subject != publicKey {
		return nil, fmt.Errorf("%w: account JWT filed as %s describes account %s",
			ErrTrustMismatch, publicKey, claims.Subject)
	}
	if claims.Issuer != operatorSubject {
		return nil, fmt.Errorf("%w: account %s was issued by operator %s, but this domain's operator is %s; "+
			"the account belongs to a different security domain",
			ErrTrustMismatch, claims.Subject, claims.Issuer, operatorSubject)
	}
	return claims, nil
}

// findDeploymentAccount locates the one account JWT that is not the system
// account. A domain has exactly two, and the deployment account is not named
// anywhere else — the broker posture names only the system account, by
// design, since a path or a second name would be another thing to keep in
// step.
func findDeploymentAccount(dep layout.Deployment, systemAccount, operatorSubject string) (*jwt.AccountClaims, error) {
	entries, err := os.ReadDir(dep.BrokerAccountsDir())
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dep.BrokerAccountsDir(), err)
	}

	var found *jwt.AccountClaims
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		publicKey, ok := accountName(entry.Name())
		if !ok {
			return nil, fmt.Errorf("%w: %s is not an account JWT", ErrTrustMismatch,
				entry.Name())
		}
		if publicKey == systemAccount {
			continue
		}
		claims, err := decodeAccountAt(dep, publicKey, operatorSubject)
		if err != nil {
			return nil, err
		}
		if found != nil {
			return nil, fmt.Errorf("%w: %s holds more than one deployment account (%s and %s); "+
				"a domain serves exactly one deployment",
				ErrTrustMismatch, dep.BrokerAccountsDir(), found.Subject, claims.Subject)
		}
		found = claims
	}
	if found == nil {
		return nil, fmt.Errorf("%w: no deployment account JWT beside the system account in %s",
			ErrTrustMismatch, dep.BrokerAccountsDir())
	}
	return found, nil
}

// accountName recovers an account public key from a JWT filename.
func accountName(filename string) (string, bool) {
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
