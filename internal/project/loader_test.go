package project

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/security/workspace"
)

// BrokerRenderSnapshot must be sealed against exactly the mutation that
// would otherwise let a caller suppress security rendering: flipping a
// secured Resolved's Insecure field to true (or swapping ProjectDir, Root,
// or BrokerPosture) after Load returns must not be visible through the
// snapshot a renderer trusts, since the snapshot is a copy captured once,
// at Load, from data no exported field aliases.
func TestBrokerRenderSnapshotIsSealedAgainstMutation(t *testing.T) {
	f := newProjectFixture(t, workspace.Policy{ClientAuthRequired: true, PeeringIdentities: true})
	r, err := Load(f.dir, BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	before := r.BrokerRenderSnapshot()
	if before.Insecure {
		t.Fatal("test setup: expected a secured snapshot")
	}
	if before.SystemAccount == "" {
		t.Fatal("test setup: expected a non-empty SystemAccount")
	}

	// Mutate every exported field a renderer might otherwise have been
	// tempted to read directly.
	r.Insecure = true
	r.ProjectDir = "/tmp/evil"
	r.Root = "/tmp/evil-root"
	r.BrokerPosture = BrokerPosture{SystemAccount: "forged", ClientAuthRequired: false}

	after := r.BrokerRenderSnapshot()
	if after != before {
		t.Errorf("BrokerRenderSnapshot changed after mutating Resolved's exported fields: before=%+v after=%+v", before, after)
	}
}

func TestLoadHappyPathEveryScope(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	now := time.Now()

	t.Run("broker", func(t *testing.T) {
		r, err := Load(f.dir, BrokerScope(), now)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if r.Insecure {
			t.Error("Insecure = true, want false under security: required")
		}
		if r.Root == "" || r.Anchors.BadgeVerifier == nil {
			t.Error("Root/Anchors not populated")
		}
		if r.SidecarBadge != nil || r.OperatorBadge != nil || r.Status != nil {
			t.Error("BrokerScope resolved something beyond the common checks")
		}
	})

	t.Run("sidecar", func(t *testing.T) {
		r, err := Load(f.dir, SidecarScope("api"), now)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if r.SidecarBadge == nil || r.SidecarBadge.Name() != "api" {
			t.Fatal("sidecar badge not resolved")
		}
	})

	t.Run("operator", func(t *testing.T) {
		r, err := Load(f.dir, OperatorScope("local"), now)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if r.OperatorBadge == nil || r.OperatorBadge.Name() != "local" {
			t.Fatal("operator badge not resolved")
		}
	})

	t.Run("status", func(t *testing.T) {
		r, err := Load(f.dir, StatusScope(), now)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if r.Status == nil || len(r.Status.Sidecars) != 1 || r.Status.Sidecars[0].Problem != "" {
			t.Fatalf("status = %+v, want one clean sidecar", r.Status)
		}
	})
}

// --- security: required | none, with and without a binding ---------------

func TestSecurityRequiredWithBinding(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	if _, err := Load(f.dir, BrokerScope(), time.Now()); err != nil {
		t.Fatalf("Load: %v", err)
	}
}

func TestSecurityRequiredMissingBindingNamesDeploymentBind(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	if err := os.Remove(filepath.Join(f.dir, "security.yaml")); err != nil {
		t.Fatal(err)
	}

	_, err := Load(f.dir, BrokerScope(), time.Now())
	if !errors.Is(err, ErrSecurityBindingMissing) {
		t.Fatalf("err = %v, want ErrSecurityBindingMissing", err)
	}
	if !strings.Contains(err.Error(), "deployment bind") {
		t.Errorf("error does not name the fix: %v", err)
	}
}

func TestSecurityNoneRunsPlaintext(t *testing.T) {
	dir := t.TempDir()
	writeProjectFiles(t, dir, "", "unused", SecurityNone, "nats://127.0.0.1:4222")

	r, err := Load(dir, BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !r.Insecure {
		t.Error("Insecure = false, want true under security: none")
	}
	if r.Root != "" || r.Anchors.BadgeVerifier != nil {
		t.Error("security: none resolved security material it must never touch")
	}
}

func TestSecurityNoneWithUnexpectedBindingIsContradictory(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	// Flip the declaration to none while leaving the binding in place —
	// exactly the contradictory state the table forbids.
	overwriteFile(t, filepath.Join(f.dir, "qunerve.yaml"),
		"version: 1\nname: example\nsecurity: none\nbroker:\n  client_url: nats://127.0.0.1:4222\n")

	_, err := Load(f.dir, BrokerScope(), time.Now())
	if !errors.Is(err, ErrSecurityBindingUnexpected) {
		t.Fatalf("err = %v, want ErrSecurityBindingUnexpected", err)
	}
}

func TestUnknownOrMissingSecurityValueIsRejectedNeverDefaulted(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"missing field", "version: 1\nname: example\nbroker:\n  client_url: tls://127.0.0.1:4222\n"},
		{"unknown value", "version: 1\nname: example\nsecurity: sometimes\nbroker:\n  client_url: tls://127.0.0.1:4222\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "qunerve.yaml"), []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(dir, BrokerScope(), time.Now()); err == nil {
				t.Fatal("an unknown/missing security value was accepted")
			}
		})
	}
}

func TestMismatchedTransportSchemeIsRejected(t *testing.T) {
	for _, tc := range []struct {
		mode SecurityMode
		url  string
	}{
		{SecurityRequired, "nats://127.0.0.1:4222"}, // required must be tls://
		{SecurityNone, "tls://127.0.0.1:4222"},      // none must be nats://
	} {
		dir := t.TempDir()
		writeProjectFiles(t, dir, "unused", "unused", tc.mode, tc.url)
		if _, err := Load(dir, BrokerScope(), time.Now()); err == nil {
			t.Errorf("mode %s accepted URL scheme in %q", tc.mode, tc.url)
		}
	}
}

// --- root resolution and the authority/ guardrail --------------------------

func TestRootResolvesRelativeToProjectNotWorkingDirectory(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())

	rel, err := filepath.Rel(f.dir, f.depRoot())
	if err != nil {
		t.Fatal(err)
	}
	overwriteFile(t, filepath.Join(f.dir, "security.yaml"),
		"version: 1\ndomain: example-security\nroot: "+rel+"\n")

	elsewhere := t.TempDir()
	wd, _ := os.Getwd()
	if err := os.Chdir(elsewhere); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	if _, err := Load(f.dir, BrokerScope(), time.Now()); err != nil {
		t.Fatalf("Load with a relative root failed from an unrelated working directory: %v", err)
	}
}

func TestRootPointedAtDomainRootIsRejected(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	overwriteFile(t, filepath.Join(f.dir, "security.yaml"),
		"version: 1\ndomain: example-security\nroot: "+f.domain+"\n")

	_, err := Load(f.dir, BrokerScope(), time.Now())
	if err == nil {
		t.Fatal("a root pointed at the domain root (containing authority/) was accepted")
	}
	if !strings.Contains(err.Error(), "authority") {
		t.Errorf("error does not explain the guardrail: %v", err)
	}
}

// Root must always be resolved and absolute, even when both the binding's
// root and the project directory passed to Load are relative.
func TestRootIsAbsoluteEvenWhenProjectDirIsRelative(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())

	rel, err := filepath.Rel(f.dir, f.depRoot())
	if err != nil {
		t.Fatal(err)
	}
	overwriteFile(t, filepath.Join(f.dir, "security.yaml"),
		"version: 1\ndomain: example-security\nroot: "+rel+"\n")

	parent := filepath.Dir(f.dir)
	wd, _ := os.Getwd()
	if err := os.Chdir(parent); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	r, err := Load(filepath.Base(f.dir), BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load with a relative project directory: %v", err)
	}
	if !filepath.IsAbs(r.Root) {
		t.Errorf("Root = %q, want an absolute path", r.Root)
	}
}

// --- portability -------------------------------------------------------------

// A deployment/ tree relocated to a different absolute path must load
// unchanged: nothing under it contains a path, so moving it costs nothing.
func TestRelocatedDeploymentTreeLoadsUnchanged(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())

	moved := filepath.Join(t.TempDir(), "moved-deployment")
	if err := os.Rename(f.depRoot(), moved); err != nil {
		t.Fatal(err)
	}
	overwriteFile(t, filepath.Join(f.dir, "security.yaml"),
		"version: 1\ndomain: example-security\nroot: "+moved+"\n")

	if _, err := Load(f.dir, BrokerScope(), time.Now()); err != nil {
		t.Fatalf("Load after relocating deployment/: %v", err)
	}
}

// --- scope isolation ---------------------------------------------------------

// The key property of scoping: a sidecar declared without a badge must not
// block an unrelated broker scope.
func TestUndeclaredOrUnbadgedSidecarDoesNotBlockBrokerScope(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeSidecar(t, f.dir, "worker") // declared, never issued a badge

	if _, err := Load(f.dir, BrokerScope(), time.Now()); err != nil {
		t.Fatalf("an unbadged sidecar declaration blocked BrokerScope: %v", err)
	}
}

func TestSidecarScopeForOneNameDoesNotRequireAnothersBadge(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeSidecar(t, f.dir, "worker") // declared, never issued a badge

	if _, err := Load(f.dir, SidecarScope("api"), time.Now()); err != nil {
		t.Fatalf("worker's missing badge blocked resolving api's: %v", err)
	}
	if _, err := Load(f.dir, SidecarScope("worker"), time.Now()); !errors.Is(err, ErrBadgeMissing) {
		t.Fatalf("err = %v, want ErrBadgeMissing for worker itself", err)
	}
}

// --- server-key.pem is never opened, for any scope --------------------------

func TestLoadNeverOpensServerKeyPEM(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	keyPath := filepath.Join(f.depRoot(), "broker", "keypair", "server-key.pem")
	if err := os.Chmod(keyPath, 0o000); err != nil {
		t.Skipf("cannot restrict permissions on this platform: %v", err)
	}
	defer os.Chmod(keyPath, 0o600)

	for _, scope := range []Scope{BrokerScope(), SidecarScope("api"), OperatorScope("local"), StatusScope()} {
		if _, err := Load(f.dir, scope, time.Now()); err != nil {
			t.Errorf("Load(%v) failed with server-key.pem unreadable: %v", scope.Kind, err)
		}
	}
}
