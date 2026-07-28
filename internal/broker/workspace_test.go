package broker

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/project"
	"github.com/qunerve/qunerve/internal/security/layout"
	"github.com/qunerve/qunerve/internal/security/workspace"
)

func TestWorkspacePathAccessors(t *testing.T) {
	ws := NewWorkspace("/example/project")

	for _, tc := range []struct {
		name string
		got  string
		want string
	}{
		{"ProjectDir", ws.ProjectDir(), "/example/project"},
		{"BrokerDir", ws.BrokerDir(), filepath.Join("/example/project", ".qunerve", "broker")},
		{"JetStreamDir", ws.JetStreamDir(), filepath.Join("/example/project", ".qunerve", "broker", "jetstream")},
		{"LogPath", ws.LogPath(), filepath.Join("/example/project", ".qunerve", "broker", "broker.log")},
		{"PIDPath", ws.PIDPath(), filepath.Join("/example/project", ".qunerve", "broker", "broker.pid")},
		{"RunDir", ws.RunDir(), filepath.Join("/example/project", ".qunerve", "run")},
		{"EffectiveConfigPath", ws.EffectiveConfigPath(), filepath.Join("/example/project", ".qunerve", "run", "broker-effective.conf")},
		{"ControlSocketPath", ws.ControlSocketPath(), filepath.Join("/example/project", ".qunerve", "run", "broker.sock")},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, tc.got, tc.want)
		}
	}
}

func TestConfigDigestIsStableForIdenticalContentAndDiffersOtherwise(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: 4222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")
	ws := NewWorkspace(resolved.BrokerRenderSnapshot().ProjectDir)

	first, err := ConfigDigest(ws)
	if err != nil {
		t.Fatalf("ConfigDigest() = %v, want success", err)
	}
	second, err := ConfigDigest(ws)
	if err != nil {
		t.Fatalf("ConfigDigest() (second read) = %v, want success", err)
	}
	if first != second {
		t.Fatalf("ConfigDigest() = %q then %q, want the same digest for unchanged content", first, second)
	}
	if first == "" {
		t.Fatal("ConfigDigest() returned an empty digest")
	}

	// Change the tracked broker.conf and re-render: under security: none
	// the top-level effective file is nothing but one `include` line
	// naming broker.conf, so this specifically proves ConfigDigest
	// reflects an edit to the included file too, not only the effective
	// file's own bytes.
	writeBrokerConf(t, resolved.BrokerRenderSnapshot().ProjectDir,
		"host: 127.0.0.1\nport: 5222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")
	resolved2, err := project.Load(resolved.BrokerRenderSnapshot().ProjectDir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := WriteEffectiveConfig(resolved2); err != nil {
		t.Fatalf("WriteEffectiveConfig: %v", err)
	}
	third, err := ConfigDigest(ws)
	if err != nil {
		t.Fatalf("ConfigDigest() (after edit) = %v, want success", err)
	}
	if third == first {
		t.Fatal("ConfigDigest() did not change after broker.conf's content changed")
	}
}

func TestConfigDigestReturnsErrorForMissingFile(t *testing.T) {
	if _, err := ConfigDigest(NewWorkspace(t.TempDir())); err == nil {
		t.Fatal("ConfigDigest() = nil, want an error when the effective configuration does not exist")
	}
}

// TestConfigDigestReflectsEditsInsideANestedInclude is the regression for
// ConfigDigest's blocker: broker.conf may itself `include` another file
// (already exercised by
// TestRenderEffectiveConfigDetectsForbiddenKeyInRelativeInclude for the
// forbidden-key check), and an edit to that nested file changes what the
// server actually runs with just as much as an edit to broker.conf
// itself does. Hashing broker-effective.conf plus only the one file it
// names directly would still miss this — conf.ParseFileWithChecksDigest
// must not.
func TestConfigDigestReflectsEditsInsideANestedInclude(t *testing.T) {
	projectDir := t.TempDir()
	writeProjectFiles(t, projectDir, "", "", project.SecurityNone, "nats://127.0.0.1:4222")
	// broker.conf's own include must resolve before the first render, so
	// extra.conf is written before broker.conf is ever loaded — unlike
	// validateFixture, which renders immediately as part of fixture setup.
	writeBrokerConf(t, projectDir, "host: 127.0.0.1\nport: 4222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\ninclude './extra.conf'\n")
	extraPath := filepath.Join(projectDir, "broker", "extra.conf")
	if err := os.WriteFile(extraPath, []byte("max_connections: 100\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ws := NewWorkspace(projectDir)
	r, err := project.Load(projectDir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := WriteEffectiveConfig(r); err != nil {
		t.Fatalf("WriteEffectiveConfig: %v", err)
	}
	before, err := ConfigDigest(ws)
	if err != nil {
		t.Fatalf("ConfigDigest() = %v, want success", err)
	}

	// Edit only the nested include — broker.conf and broker-effective.conf
	// themselves are untouched.
	if err := os.WriteFile(extraPath, []byte("max_connections: 200\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	after, err := ConfigDigest(ws)
	if err != nil {
		t.Fatalf("ConfigDigest() (after nested-include edit) = %v, want success", err)
	}

	if after == before {
		t.Fatal("ConfigDigest() did not change after editing a file broker.conf includes nested inside it")
	}
}

func TestDeploymentSecurityIdentityIsNoneForInsecureProject(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: 4222\n")
	got, err := DeploymentSecurityIdentity(resolved.BrokerRenderSnapshot())
	if err != nil {
		t.Fatalf("DeploymentSecurityIdentity() = %v, want success", err)
	}
	if got != "none" {
		t.Fatalf("DeploymentSecurityIdentity() = %q, want %q for an insecure project", got, "none")
	}
}

func TestDeploymentSecurityIdentityIsStableAndSecuredNotNone(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\n")
	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	first, err := DeploymentSecurityIdentity(r.BrokerRenderSnapshot())
	if err != nil {
		t.Fatalf("DeploymentSecurityIdentity() = %v, want success", err)
	}
	if first == "none" || first == "" {
		t.Fatalf("DeploymentSecurityIdentity() = %q, want a real, non-empty, non-\"none\" identity for a secured project", first)
	}

	second, err := DeploymentSecurityIdentity(r.BrokerRenderSnapshot())
	if err != nil {
		t.Fatalf("DeploymentSecurityIdentity() (second call) = %v, want success", err)
	}
	if first != second {
		t.Fatalf("DeploymentSecurityIdentity() = %q then %q, want the same identity for the same trust material", first, second)
	}
}

// TestDeploymentSecurityIdentityDiffersAcrossDomains proves the identity
// is actually derived from the bound domain's own trust material, not a
// fixed value every secured project shares — the whole point is catching
// a project rebound to a *different* domain.
func TestDeploymentSecurityIdentityDiffersAcrossDomains(t *testing.T) {
	f1 := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f1.dir, "host: 127.0.0.1\nport: 4222\n")
	r1, err := project.Load(f1.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	id1, err := DeploymentSecurityIdentity(r1.BrokerRenderSnapshot())
	if err != nil {
		t.Fatalf("DeploymentSecurityIdentity() = %v, want success", err)
	}

	f2 := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f2.dir, "host: 127.0.0.1\nport: 4222\n")
	r2, err := project.Load(f2.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	id2, err := DeploymentSecurityIdentity(r2.BrokerRenderSnapshot())
	if err != nil {
		t.Fatalf("DeploymentSecurityIdentity() = %v, want success", err)
	}

	if id1 == id2 {
		t.Fatal("DeploymentSecurityIdentity() gave the same identity for two independently issued domains")
	}
}

// TestDeploymentSecurityIdentityChangesWithDeploymentAccount proves the
// deployment account — the account that actually owns application
// JetStream data, distinct from the system account — is genuinely part
// of the hash, not merely resolved and ignored: replacing only the
// deployment account JWT's bytes on disk (holding the trust CA, operator
// JWT, and system account JWT completely fixed) must change the
// identity. Hashing only the system account JWT (the original,
// incomplete implementation) would leave this identity unchanged, since
// nothing else read here would have moved.
func TestDeploymentSecurityIdentityChangesWithDeploymentAccount(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\n")
	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	snap := r.BrokerRenderSnapshot()
	if snap.DeploymentAccount == "" {
		t.Fatal("BrokerRenderSnapshot().DeploymentAccount is empty, want the resolved deployment account's public key")
	}
	if snap.DeploymentAccount == snap.SystemAccount {
		t.Fatal("DeploymentAccount == SystemAccount, want two distinct accounts")
	}

	before, err := DeploymentSecurityIdentity(snap)
	if err != nil {
		t.Fatalf("DeploymentSecurityIdentity() = %v, want success", err)
	}

	dep := layout.NewDeployment(snap.Root)
	deployAcctPath, err := dep.BrokerAccountJWT(snap.DeploymentAccount)
	if err != nil {
		t.Fatal(err)
	}
	original, err := os.ReadFile(deployAcctPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(deployAcctPath, append(append([]byte{}, original...), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	after, err := DeploymentSecurityIdentity(snap)
	if err != nil {
		t.Fatalf("DeploymentSecurityIdentity() after editing the deployment account JWT = %v, want success", err)
	}
	if after == before {
		t.Fatal("DeploymentSecurityIdentity() did not change after editing the deployment account JWT's own bytes")
	}
}

func TestDeploymentSecurityIdentityIgnoresPostLoadMutationOfInsecure(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\n")
	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	secured, err := DeploymentSecurityIdentity(r.BrokerRenderSnapshot())
	if err != nil {
		t.Fatalf("DeploymentSecurityIdentity() = %v, want success", err)
	}

	r.Insecure = true // the attempted suppression
	got, err := DeploymentSecurityIdentity(r.BrokerRenderSnapshot())
	if err != nil {
		t.Fatalf("DeploymentSecurityIdentity() after mutation = %v, want success", err)
	}
	if got != secured {
		t.Fatalf("DeploymentSecurityIdentity() = %q after mutating Resolved.Insecure, want the sealed snapshot's own %q",
			got, secured)
	}
}

// TestCheckDeploymentSecurityIdentityRecordsOnFirstStart proves a
// project with no recorded marker yet — a first-ever start — succeeds
// and writes the current identity, rather than refusing every project's
// very first start for lack of a prior identity to compare against.
func TestCheckDeploymentSecurityIdentityRecordsOnFirstStart(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: 4222\n")
	snap := resolved.BrokerRenderSnapshot()
	ws := NewWorkspace(snap.ProjectDir)

	if err := CheckDeploymentSecurityIdentity(ws, snap); err != nil {
		t.Fatalf("CheckDeploymentSecurityIdentity() = %v, want success on a first start", err)
	}
	recorded, err := os.ReadFile(ws.SecurityIdentityPath())
	if err != nil {
		t.Fatalf("read %s: %v, want it recorded", ws.SecurityIdentityPath(), err)
	}
	if string(recorded) != "none" {
		t.Fatalf("recorded identity = %q, want %q", recorded, "none")
	}
}

// TestCheckDeploymentSecurityIdentityRefusesWhenMarkerAbsentButDataExists
// is the regression for the gap in the original implementation: real
// JetStream data with no recorded marker at all (predating the marker's
// introduction, or one that was lost) must not be silently adopted under
// whatever identity happens to be current — that would be silently
// opening existing data under a possibly different security domain. It
// must instead refuse, the same way a genuine recorded mismatch does.
func TestCheckDeploymentSecurityIdentityRefusesWhenMarkerAbsentButDataExists(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: 4222\n")
	snap := resolved.BrokerRenderSnapshot()
	ws := NewWorkspace(snap.ProjectDir)

	if err := os.MkdirAll(ws.JetStreamDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws.JetStreamDir(), "some.db"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Deliberately no marker written at ws.SecurityIdentityPath().

	err := CheckDeploymentSecurityIdentity(ws, snap)
	if !errors.Is(err, ErrTrustStorageMismatch) {
		t.Fatalf("CheckDeploymentSecurityIdentity() with data but no marker = %v, want ErrTrustStorageMismatch", err)
	}
	if _, statErr := os.Stat(ws.SecurityIdentityPath()); statErr == nil {
		t.Fatal("CheckDeploymentSecurityIdentity() wrote a marker despite refusing — it must not adopt an identity it also rejected")
	}
}

// TestCheckDeploymentSecurityIdentitySucceedsWhenUnchanged proves a
// second check against the same, matching recorded identity succeeds
// silently — the ordinary "started before, starting again" case.
func TestCheckDeploymentSecurityIdentitySucceedsWhenUnchanged(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: 4222\n")
	snap := resolved.BrokerRenderSnapshot()
	ws := NewWorkspace(snap.ProjectDir)

	if err := CheckDeploymentSecurityIdentity(ws, snap); err != nil {
		t.Fatalf("first CheckDeploymentSecurityIdentity() = %v, want success", err)
	}
	if err := os.MkdirAll(ws.JetStreamDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws.JetStreamDir(), "some.db"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckDeploymentSecurityIdentity(ws, snap); err != nil {
		t.Fatalf("second CheckDeploymentSecurityIdentity() (with data present, identity unchanged) = %v, want success", err)
	}
}

// TestCheckDeploymentSecurityIdentityRefusesMismatchWhenDataExists is the
// core trust/storage-mismatch regression: once real JetStream data
// exists under a recorded identity, a start under a *different* identity
// (a rebind to another domain, in this fixture) must be refused rather
// than silently opening that data under the new identity.
func TestCheckDeploymentSecurityIdentityRefusesMismatchWhenDataExists(t *testing.T) {
	f1 := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f1.dir, "host: 127.0.0.1\nport: 4222\n")
	r1, err := project.Load(f1.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	snap1 := r1.BrokerRenderSnapshot()
	ws := NewWorkspace(snap1.ProjectDir)
	if err := CheckDeploymentSecurityIdentity(ws, snap1); err != nil {
		t.Fatalf("first CheckDeploymentSecurityIdentity() = %v, want success", err)
	}
	if err := os.MkdirAll(ws.JetStreamDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws.JetStreamDir(), "some.db"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}

	// A second, independently issued domain, bound into the *same*
	// project directory in place of the first — the rebind
	// CheckDeploymentSecurityIdentity exists to catch.
	f2 := newProjectFixture(t, workspace.DefaultPolicy())
	securityYAML, err := os.ReadFile(filepath.Join(f2.dir, "security.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f1.dir, "security.yaml"), securityYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	r2, err := project.Load(f1.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load (rebound): %v", err)
	}
	snap2 := r2.BrokerRenderSnapshot()

	err = CheckDeploymentSecurityIdentity(ws, snap2)
	if !errors.Is(err, ErrTrustStorageMismatch) {
		t.Fatalf("CheckDeploymentSecurityIdentity() after rebind with existing data = %v, want ErrTrustStorageMismatch", err)
	}
}

// TestCheckDeploymentSecurityIdentityAdoptsMismatchWhenNoDataExists is
// the non-vacuity counterpart: the very same identity change as above,
// but with no JetStream data recorded yet, must succeed and simply
// re-record the new identity — nothing unsafe has happened yet, so this
// must not be confused with a real trust/storage mismatch.
func TestCheckDeploymentSecurityIdentityAdoptsMismatchWhenNoDataExists(t *testing.T) {
	f1 := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f1.dir, "host: 127.0.0.1\nport: 4222\n")
	r1, err := project.Load(f1.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	snap1 := r1.BrokerRenderSnapshot()
	ws := NewWorkspace(snap1.ProjectDir)
	if err := CheckDeploymentSecurityIdentity(ws, snap1); err != nil {
		t.Fatalf("first CheckDeploymentSecurityIdentity() = %v, want success", err)
	}
	// Deliberately no JetStream data written this time.

	f2 := newProjectFixture(t, workspace.DefaultPolicy())
	securityYAML, err := os.ReadFile(filepath.Join(f2.dir, "security.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f1.dir, "security.yaml"), securityYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	r2, err := project.Load(f1.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load (rebound): %v", err)
	}
	snap2 := r2.BrokerRenderSnapshot()

	if err := CheckDeploymentSecurityIdentity(ws, snap2); err != nil {
		t.Fatalf("CheckDeploymentSecurityIdentity() after rebind with no existing data = %v, want success", err)
	}
	recorded, err := os.ReadFile(ws.SecurityIdentityPath())
	if err != nil {
		t.Fatal(err)
	}
	id2, err := DeploymentSecurityIdentity(snap2)
	if err != nil {
		t.Fatal(err)
	}
	if string(recorded) != id2 {
		t.Fatalf("recorded identity = %q, want it updated to the new identity %q", recorded, id2)
	}
}

func TestLifecycleLoggerRedactsAndFormats(t *testing.T) {
	var buf bytes.Buffer
	l := NewLifecycleLogger(&buf)
	seed := "SU" + strings.Repeat("A", 60)

	l.Printf("provisioning failed using seed %s", seed)

	out := buf.String()
	if strings.Contains(out, seed) {
		t.Errorf("LifecycleLogger wrote an unredacted seed: %s", out)
	}
	if !strings.Contains(out, "[REDACTED SEED]") {
		t.Errorf("LifecycleLogger did not redact its output: %s", out)
	}
	if !strings.Contains(out, "LIFECYCLE") {
		t.Errorf("LifecycleLogger output missing its own type marker: %s", out)
	}
}

func TestLifecycleLoggerPreservesOrdinaryText(t *testing.T) {
	var buf bytes.Buffer
	l := NewLifecycleLogger(&buf)

	l.Printf("control socket bound at %s", "/tmp/broker.sock")

	if !strings.Contains(buf.String(), "control socket bound at /tmp/broker.sock") {
		t.Errorf("LifecycleLogger output = %q, want the ordinary message preserved", buf.String())
	}
}
