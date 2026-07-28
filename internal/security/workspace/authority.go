package workspace

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"fmt"
	"os"

	"github.com/qunerve/qunerve/internal/natspki"
	"github.com/qunerve/qunerve/internal/security/identity"
)

// ErrAuthorityMismatch reports that material under authority/ does not
// correspond to the domain it was loaded for: a CA that doesn't match the
// copy published under deployment/trust/, an account seed for the wrong
// account, or a badge-signing key that doesn't match its own published
// verifier.
//
// Every one of these means authority/ was edited, restored from a different
// domain's backup, or otherwise no longer holds what deployment/ was issued
// from. A correctly signed artifact built from swapped-in material would
// still verify — the signature only proves internal consistency, not that
// the key came from this domain — so this check is what catches it before
// anything is issued.
var ErrAuthorityMismatch = errors.New("security domain authority material does not match this domain")

// loadIssuingAuthority loads exactly the key material badge issuance needs —
// both CAs, the account signer, and the badge-signing key — and binds each
// piece to dom before returning it.
//
// It never opens authority/operator.seed. Issuing a credential mints a NATS
// user and signs a badge — neither operation touches the key that signs
// accounts, and a function whose signature makes that key unavailable cannot
// accidentally come to depend on it later.
func loadIssuingAuthority(dom *Domain) (*identity.Authority, error) {
	auth := dom.paths.Authority()
	dep := dom.paths.Deployment()

	brokerCA, err := loadBoundCA(auth.CACert(), auth.CAKey(), dep.TrustCA())
	if err != nil {
		return nil, err
	}
	peeringCA, err := loadBoundCA(auth.PeeringCACert(), auth.PeeringCAKey(), dep.TrustPeeringCA())
	if err != nil {
		return nil, err
	}
	trust, err := loadAccountSigner(auth.AccountSeed())
	if err != nil {
		return nil, err
	}
	if trust.AccountPublicKey != dom.AccountPublicKey() {
		return nil, fmt.Errorf("%w: %s holds the seed for account %s, but this domain's account is %s",
			ErrAuthorityMismatch, auth.AccountSeed(), trust.AccountPublicKey, dom.AccountPublicKey())
	}
	signingKey, err := loadBoundSigningKey(auth.BadgeSigningKey(), auth.BadgeSigningPub(), dep.TrustBadgeSigningPub())
	if err != nil {
		return nil, err
	}
	return &identity.Authority{
		BrokerCA:        brokerCA,
		PeeringCA:       peeringCA,
		Trust:           trust,
		BadgeSigningKey: signingKey,
	}, nil
}

// loadCertAuthority loads only the broker CA — what reissuing the broker's
// server certificate needs — bound to the trust anchor deployment/ publishes
// for it. The account seed, the peering CA, the badge-signing key, and
// operator.seed are all left untouched.
func loadCertAuthority(dom *Domain) (*identity.Authority, error) {
	brokerCA, err := loadBoundCA(dom.paths.Authority().CACert(), dom.paths.Authority().CAKey(), dom.paths.Deployment().TrustCA())
	if err != nil {
		return nil, err
	}
	return &identity.Authority{BrokerCA: brokerCA}, nil
}

// loadCA reads a CA's certificate and private key and confirms they actually
// form a pair before handing either back.
//
// tls.X509KeyPair performs exactly the correspondence check a mismatched
// pair would otherwise pass silently through: natspki.LoadCA parses the two
// files independently and never compares them, so without this a swapped-in
// key that happens to parse as an EC private key would be accepted as this
// CA's signer.
func loadCA(certPath, keyPath string) (*natspki.CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", certPath, err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", keyPath, err)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		return nil, fmt.Errorf("%w: %s and %s do not form a matching pair: %v",
			ErrAuthorityMismatch, certPath, keyPath, err)
	}
	ca, err := natspki.LoadCA(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load CA from %s: %w", certPath, err)
	}
	return ca, nil
}

// loadBoundCA loads a CA and confirms its certificate is byte-identical to
// the copy deployment/trust/ publishes for it.
//
// The two are written together by security new and never rewritten except in
// step with each other, so any difference means authority/ holds a
// certificate — and therefore a key — from somewhere else. A correctly
// self-signed CA of the attacker's own making would pass loadCA's keypair
// check on its own; only comparing against the published anchor catches it.
func loadBoundCA(certPath, keyPath, trustAnchorPath string) (*natspki.CA, error) {
	ca, err := loadCA(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	anchorPEM, err := os.ReadFile(trustAnchorPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", trustAnchorPath, err)
	}
	if !bytes.Equal(anchorPEM, ca.CertPEM) {
		return nil, fmt.Errorf("%w: %s does not match the published trust anchor %s",
			ErrAuthorityMismatch, certPath, trustAnchorPath)
	}
	return ca, nil
}

func loadAccountSigner(seedPath string) (*natspki.Trust, error) {
	seed, err := os.ReadFile(seedPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", seedPath, err)
	}
	trust, err := natspki.LoadAccountSigner(seed)
	if err != nil {
		return nil, fmt.Errorf("load account signer from %s: %w", seedPath, err)
	}
	return trust, nil
}

// loadBoundSigningKey loads the badge-signing private key and confirms its
// public half matches both places the verifier is published: the copy beside
// the key itself under authority/, and the copy deployment/trust/ hands to
// every consumer. A signing key that doesn't match its own domain's verifier
// would sign badges nothing in this domain can verify — or worse, badges
// that verify against a different domain's published key.
func loadBoundSigningKey(keyPath, authorityPubPath, trustPubPath string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", keyPath, err)
	}
	key, err := identity.DecodeSigningKey(data)
	if err != nil {
		return nil, fmt.Errorf("decode %s: %w", keyPath, err)
	}
	derived, ok := key.Public().(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s does not hold an Ed25519 key", keyPath)
	}

	for _, verifierPath := range []string{authorityPubPath, trustPubPath} {
		pubData, err := os.ReadFile(verifierPath)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", verifierPath, err)
		}
		published, err := identity.DecodeVerifier(pubData)
		if err != nil {
			return nil, fmt.Errorf("decode %s: %w", verifierPath, err)
		}
		if !derived.Equal(published) {
			return nil, fmt.Errorf("%w: %s does not match the published verifier %s",
				ErrAuthorityMismatch, keyPath, verifierPath)
		}
	}
	return key, nil
}
