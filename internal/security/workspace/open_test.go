package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qunerve/qunerve/internal/security/layout"
)

func TestOpenReadsBackWhatCreateWrote(t *testing.T) {
	want := Policy{ClientAuthRequired: true, PeeringIdentities: false}
	root := createDomain(t, want)

	dom, err := Open(root)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if dom.Name != "example-security" {
		t.Errorf("Name = %q, want example-security", dom.Name)
	}
	if dom.Policy != want {
		t.Errorf("Policy = %+v, want %+v", dom.Policy, want)
	}
	if len(dom.CertificateSANs) != 2 {
		t.Errorf("CertificateSANs = %v, want the loopback pair", dom.CertificateSANs)
	}
}

func TestOpenRejectsNonDomain(t *testing.T) {
	t.Run("empty directory", func(t *testing.T) {
		_, err := Open(t.TempDir())
		if !errors.Is(err, ErrNotADomain) {
			t.Fatalf("err = %v, want ErrNotADomain", err)
		}
	})

	// A domain root with no deployment subtree is distinguishable from "you
	// are in the wrong directory", so the operator is told which it is.
	t.Run("security.yaml without deployment", func(t *testing.T) {
		dir := t.TempDir()
		body := "version: 1\nname: half\nmode: local\ntls:\n  broker:\n    client_auth_required: false\n" +
			"  peering:\n    identities_enabled: true\nbroker:\n  certificate_sans:\n    - localhost\n"
		if err := os.WriteFile(filepath.Join(dir, "security.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := Open(dir)
		if !errors.Is(err, ErrNotADomain) {
			t.Fatalf("err = %v, want ErrNotADomain", err)
		}
		if !strings.Contains(err.Error(), "deployment.yaml") {
			t.Errorf("error does not say what is missing: %v", err)
		}
	})

	// security badge new calls OpenForWriting — the same entry point every
	// domain-side writing command uses — so this is also the test for
	// "issuance refuses to run against a project": a project's own
	// security.yaml is a three-field binding (version, domain, root) shaped
	// nothing like a domain's (name, mode, tls, broker),
	// so it must be refused rather than partially decoded into one.
	t.Run("a deployment project's security.yaml", func(t *testing.T) {
		dir := t.TempDir()
		body := "version: 1\ndomain: example-security\nroot: ../example-security/deployment\n"
		if err := os.WriteFile(filepath.Join(dir, "security.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenForWriting(dir); err == nil {
			t.Fatal("OpenForWriting(project directory) = nil, want a refusal — badge issuance must not run against a project")
		}
	})
}

// Editing the immutable tls block is refused, not migrated: no command has
// the blast radius to reissue every badge, the bootstrap credential, and the
// broker posture together.
func TestOpenRefusesEditedPolicy(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	securityYAML := layout.NewDomain(root).SecurityYAML()

	before := snapshotTree(t, root)

	data, err := os.ReadFile(securityYAML)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(data), "client_auth_required: false", "client_auth_required: true", 1)
	if edited == string(data) {
		t.Fatal("test setup: policy line not found in security.yaml")
	}
	if err := os.WriteFile(securityYAML, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err = Open(root)
	if !errors.Is(err, ErrPolicyEdited) {
		t.Fatalf("err = %v, want ErrPolicyEdited", err)
	}
	// The message must name the only remedy, since there is no repair.
	if !strings.Contains(err.Error(), "new domain") {
		t.Errorf("error does not name creating a new domain: %v", err)
	}

	// A refusal changes nothing on disk. Only the file the test edited
	// differs; no artifact was reissued or rewritten in response.
	after := snapshotTree(t, root)
	for path, sum := range before {
		if path == securityYAML {
			continue
		}
		if after[path] != sum {
			t.Errorf("refused Open modified %s", path)
		}
	}
	if len(after) != len(before) {
		t.Errorf("refused Open changed the file set: %d entries before, %d after", len(before), len(after))
	}

	// Restoring the declaration makes the domain usable again, proving the
	// refusal was the only effect.
	if err := os.WriteFile(securityYAML, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(root); err != nil {
		t.Fatalf("Open after restoring security.yaml: %v", err)
	}
}

func TestOpenRejectsUnknownFields(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	securityYAML := layout.NewDomain(root).SecurityYAML()

	data, err := os.ReadFile(securityYAML)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(securityYAML, append(data, []byte("\nsurprise: true\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(root); err == nil {
		t.Fatal("Open accepted an unknown field; a typo in a security file must fail loudly")
	}
}

func TestOpenRejectsDomainNameMismatch(t *testing.T) {
	root := createDomain(t, DefaultPolicy())
	deploymentYAML := layout.NewDomain(root).Deployment().DeploymentYAML()

	data, err := os.ReadFile(deploymentYAML)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(data), "domain: example-security", "domain: other-security", 1)
	if err := os.WriteFile(deploymentYAML, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(root); err == nil {
		t.Fatal("Open accepted a deployment snapshot naming a different domain")
	}
}

// snapshotTree records the size and mode of every entry, enough to detect a
// rewrite without reading secret material into the test's memory.
func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		out[path] = info.Mode().String() + ":" + itoa(info.Size()) + ":" + info.ModTime().UTC().String()
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return out
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
