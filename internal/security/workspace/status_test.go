package workspace

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/qunerve/qunerve/internal/security/layout"
)

// security status must report SAN drift in both directions: a name
// security.yaml declares that the issued certificate does not
// cover, and a name the certificate covers that is no longer declared.

// editCertificateSANs replaces old with new in security.yaml's
// broker.certificate_sans list — the same string-replace pattern
// TestOpenRefusesEditedPolicy uses for the immutable tls block, applied
// here to the mutable SAN list instead. Fails the test if old is not
// found exactly once, so a drifted fixture never silently no-ops.
func editCertificateSANs(t *testing.T, securityYAML, old, new string) {
	t.Helper()
	data, err := os.ReadFile(securityYAML)
	if err != nil {
		t.Fatal(err)
	}
	body := string(data)
	if strings.Count(body, old) != 1 {
		t.Fatalf("test setup: expected exactly one occurrence of %q in security.yaml", old)
	}
	edited := strings.Replace(body, old, new, 1)
	if err := os.WriteFile(securityYAML, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestDiagnoseReportsMissingSAN declares a SAN after the certificate was
// issued, without reissuing: the certificate does not cover it, so it must
// be reported as missing, not silently ignored.
func TestDiagnoseReportsMissingSAN(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	securityYAML := layout.NewDomain(root).SecurityYAML()

	editCertificateSANs(t, securityYAML, "        - 127.0.0.1\n", "        - 127.0.0.1\n        - extra.example.com\n")

	report, err := Diagnose(root)
	if err != nil {
		t.Fatalf("Diagnose: %v", err)
	}
	if !slices.Contains(report.MissingSANs, "extra.example.com") {
		t.Errorf("MissingSANs = %v, want it to include the newly declared, unissued SAN", report.MissingSANs)
	}
	if len(report.ExtraSANs) != 0 {
		t.Errorf("ExtraSANs = %v, want none — nothing was removed from the declaration", report.ExtraSANs)
	}
}

// TestDiagnoseReportsExtraSAN issues a certificate covering a SAN, then
// removes it from the declaration: the certificate still covers a name
// that is no longer declared, and that drift must be reported too.
func TestDiagnoseReportsExtraSAN(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	securityYAML := layout.NewDomain(root).SecurityYAML()

	editCertificateSANs(t, securityYAML, "        - 127.0.0.1\n", "        - 127.0.0.1\n        - extra.example.com\n")
	dom, err := OpenForWriting(root)
	if err != nil {
		t.Fatalf("OpenForWriting: %v", err)
	}
	if err := ReissueCertificate(dom); err != nil {
		t.Fatalf("ReissueCertificate: %v", err)
	}
	editCertificateSANs(t, securityYAML, "        - 127.0.0.1\n        - extra.example.com\n", "        - 127.0.0.1\n")

	report, err := Diagnose(root)
	if err != nil {
		t.Fatalf("Diagnose: %v", err)
	}
	if !slices.Contains(report.ExtraSANs, "extra.example.com") {
		t.Errorf("ExtraSANs = %v, want it to include the issued-but-no-longer-declared SAN", report.ExtraSANs)
	}
	if len(report.MissingSANs) != 0 {
		t.Errorf("MissingSANs = %v, want none — everything still declared is covered", report.MissingSANs)
	}
}
