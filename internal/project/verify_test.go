package project

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"

	"github.com/qunerve/qunerve/internal/security/layout"
	"github.com/qunerve/qunerve/internal/security/workspace"
)

// A trust anchor file is exactly one certificate. AppendCertsFromPEM would
// happily accept a second, concatenated block and trust it too — silently
// widening what this deployment trusts — so loadCertPool must reject any
// trailing PEM content instead.
func TestTrustAnchorWithTrailingCertificateIsRejected(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	other := newProjectFixture(t, workspace.DefaultPolicy())

	caPath := filepath.Join(f.depRoot(), "trust", "ca.pem")
	original := mustReadFile(t, caPath)
	foreign := mustReadFile(t, filepath.Join(other.depRoot(), "trust", "ca.pem"))
	bundle := append(append([]byte{}, original...), foreign...)
	overwriteFile(t, caPath, string(bundle))

	_, err := Load(f.dir, BrokerScope(), time.Now())
	if err == nil {
		t.Fatal("a trust anchor with a second, concatenated certificate was accepted")
	}
	if !strings.Contains(err.Error(), "more than one certificate") {
		t.Errorf("error does not explain the cause: %v", err)
	}
}

func TestCertificateForeignCAIsRejected(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	other := newProjectFixture(t, workspace.DefaultPolicy())

	overwriteFile(t, filepath.Join(f.depRoot(), "trust", "ca.pem"),
		string(mustReadFile(t, filepath.Join(other.depRoot(), "trust", "ca.pem"))))

	_, err := Load(f.dir, BrokerScope(), time.Now())
	if !errors.Is(err, ErrCertificateProblem) {
		t.Fatalf("err = %v, want ErrCertificateProblem", err)
	}
}

func TestCertificateNotYetValidIsRejected(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	// The certificate's NotBefore is roughly "now minus an hour" at
	// generation time; evaluating from well before that must fail.
	past := time.Now().Add(-365 * 24 * time.Hour)
	if _, err := Load(f.dir, BrokerScope(), past); !errors.Is(err, ErrCertificateProblem) {
		t.Fatalf("err = %v, want ErrCertificateProblem", err)
	}
}

func TestCertificateExpiredIsRejected(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	// Broker certificates live for 90 days; evaluating well beyond that must
	// fail without needing to wait for it.
	future := time.Now().Add(365 * 24 * time.Hour)
	_, err := Load(f.dir, BrokerScope(), future)
	if !errors.Is(err, ErrCertificateProblem) {
		t.Fatalf("err = %v, want ErrCertificateProblem", err)
	}
	if !strings.Contains(err.Error(), "validity window") {
		t.Errorf("error does not explain expiry: %v", err)
	}
}

func TestCertificateHostNotCoveredNamesTheFix(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	overwriteFile(t, filepath.Join(f.dir, "qunerve.yaml"),
		"version: 1\nname: example\nsecurity: required\nbroker:\n  client_url: tls://broker.internal:4222\n")

	_, err := Load(f.dir, BrokerScope(), time.Now())
	if !errors.Is(err, ErrCertificateProblem) {
		t.Fatalf("err = %v, want ErrCertificateProblem", err)
	}
	for _, want := range []string{"not covered by the certificate", "certificate covers:", "cert reissue"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
}

func TestCertificateHostCoveredByIPLiteralSucceeds(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy()) // default SANs: localhost, 127.0.0.1
	overwriteFile(t, filepath.Join(f.dir, "qunerve.yaml"),
		"version: 1\nname: example\nsecurity: required\nbroker:\n  client_url: tls://127.0.0.1:4222\n")

	if _, err := Load(f.dir, BrokerScope(), time.Now()); err != nil {
		t.Fatalf("Load with an IP-literal host: %v", err)
	}
}

// --- broker-security.yaml cross-checks, implemented on the project side
// --- because this package cannot import authority workspace code ----------

func TestBrokerPostureSystemAccountMismatchIsRejected(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	path := filepath.Join(f.depRoot(), "broker", "broker-security.yaml")
	data := string(mustReadFile(t, path))
	edited := strings.Replace(data, "system_account: ", "system_account: ABADACCOUNTKEYTHATNEVERSIGNEDANYTHINGXXXXXXXXXXXXXXXXX #", 1)
	if edited == data {
		t.Fatal("test setup: system_account line not found")
	}
	overwriteFile(t, path, edited)

	_, err := Load(f.dir, BrokerScope(), time.Now())
	if !errors.Is(err, ErrTrustMismatch) {
		t.Fatalf("err = %v, want ErrTrustMismatch", err)
	}
}

func TestBrokerPostureClientAuthMismatchIsRejected(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy()) // client_auth_required: false
	path := filepath.Join(f.depRoot(), "broker", "broker-security.yaml")
	data := string(mustReadFile(t, path))
	edited := strings.Replace(data, "client_auth_required: false", "client_auth_required: true", 1)
	if edited == data {
		t.Fatal("test setup: client_auth_required line not found")
	}
	overwriteFile(t, path, edited)

	_, err := Load(f.dir, BrokerScope(), time.Now())
	if !errors.Is(err, ErrTrustMismatch) {
		t.Fatalf("err = %v, want ErrTrustMismatch", err)
	}
}

// The filename and subject can agree while the account still belongs to a
// different domain: re-sign the real system account claims — same
// subject, same name — under a freshly generated, unrelated operator
// keypair. Nothing about the file's shape is wrong; only its issuer is.
func TestBrokerPostureForeignOperatorIssuerIsRejected(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	dep := layout.NewDeployment(f.depRoot())

	opJWT := mustReadFile(t, dep.BrokerOperatorJWT())
	opClaims, err := jwt.DecodeOperatorClaims(string(opJWT))
	if err != nil {
		t.Fatal(err)
	}
	acctPath, err := dep.BrokerAccountJWT(opClaims.SystemAccount)
	if err != nil {
		t.Fatal(err)
	}
	acctClaims, err := jwt.DecodeAccountClaims(string(mustReadFile(t, acctPath)))
	if err != nil {
		t.Fatal(err)
	}

	foreignOperator, err := nkeys.CreateOperator()
	if err != nil {
		t.Fatal(err)
	}
	forged, err := acctClaims.Encode(foreignOperator)
	if err != nil {
		t.Fatal(err)
	}
	overwriteFile(t, acctPath, forged)

	_, err = Load(f.dir, BrokerScope(), time.Now())
	if !errors.Is(err, ErrTrustMismatch) {
		t.Fatalf("err = %v, want ErrTrustMismatch", err)
	}
	if !strings.Contains(err.Error(), "different security domain") {
		t.Errorf("error does not identify the cause: %v", err)
	}
}

func TestBootstrapKeypairPresenceMustMatchPolicy(t *testing.T) {
	t.Run("required but absent", func(t *testing.T) {
		f := newProjectFixture(t, workspace.Policy{ClientAuthRequired: true, PeeringIdentities: true})
		if err := os.RemoveAll(filepath.Join(f.depRoot(), "bootstrap", "keypair")); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(f.dir, BrokerScope(), time.Now()); !errors.Is(err, ErrTrustMismatch) {
			t.Fatalf("err = %v, want ErrTrustMismatch", err)
		}
	})

	t.Run("present but not required", func(t *testing.T) {
		f := newProjectFixture(t, workspace.DefaultPolicy()) // client_auth_required: false
		if err := os.MkdirAll(filepath.Join(f.depRoot(), "bootstrap", "keypair"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(f.dir, BrokerScope(), time.Now()); !errors.Is(err, ErrTrustMismatch) {
			t.Fatalf("err = %v, want ErrTrustMismatch", err)
		}
	})
}
