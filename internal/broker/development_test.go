package broker

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/project"
)

// TestValidateDevelopmentPostureAcceptsTheDefaultSeed proves the exact
// seed `deployment new` writes (internal/project.New's brokerConfSeed)
// passes its own validation — the two are meant to agree by construction,
// so a freshly created project must never fail the check
// ValidateDevelopmentPosture exists to enforce on it.
func TestValidateDevelopmentPostureAcceptsTheDefaultSeed(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "example")
	if err := project.New(project.NewOptions{Name: "example", Target: target, InvocationDir: parent}); err != nil {
		t.Fatalf("New: %v", err)
	}

	resolved, err := project.Load(target, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := WriteEffectiveConfig(resolved); err != nil {
		t.Fatalf("WriteEffectiveConfig: %v", err)
	}

	if err := ValidateDevelopmentPosture(resolved); err != nil {
		t.Fatalf("ValidateDevelopmentPosture() = %v, want success for the default seed", err)
	}
}

// validateFixture builds a security: none project with the given
// broker.conf body, renders its effective configuration, and returns the
// Resolved ValidateDevelopmentPosture is called against — the common setup
// every posture test below shares.
func validateFixture(t *testing.T, brokerConf string) *project.Resolved {
	t.Helper()
	dir := t.TempDir()
	writeProjectFiles(t, dir, "", "", project.SecurityNone, "nats://127.0.0.1:4222")
	writeBrokerConf(t, dir, brokerConf)

	resolved, err := project.Load(dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := WriteEffectiveConfig(resolved); err != nil {
		t.Fatalf("WriteEffectiveConfig: %v", err)
	}
	return resolved
}

// store_dir is set at the top level here, deliberately outside any
// jetstream {} block: NATS's own parser accepts store_dir as either a
// top-level key or a jetstream-block key, and setting it without a
// jetstream key at all leaves Options.JetStream false while
// Options.StoreDir is still populated and in-bounds. This isolates the
// jetstream-enabled check on its own — with an ordinary omitted-block
// fixture, StoreDir would default to empty and resolve to the project
// root itself, which the store_dir-containment check would also (and
// correctly) reject, masking whether the jetstream-enabled check on its
// own does anything at all.
func TestValidateDevelopmentPostureRejectsJetStreamDisabled(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: 4222\nstore_dir: \".qunerve/broker/jetstream\"\n")

	if err := ValidateDevelopmentPosture(resolved); err == nil {
		t.Fatal("ValidateDevelopmentPosture() = nil, want an error when jetstream is not enabled")
	}
}

func TestValidateDevelopmentPostureRejectsPortMismatch(t *testing.T) {
	// qunerve.yaml declares port 4222 (validateFixture's fixed client_url);
	// broker.conf listens on a different one.
	resolved := validateFixture(t, "host: 127.0.0.1\nport: 5222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")

	err := ValidateDevelopmentPosture(resolved)
	if err == nil {
		t.Fatal("ValidateDevelopmentPosture() = nil, want an error on a port mismatch")
	}
}

func TestValidateDevelopmentPostureRejectsNonLoopbackWhenEndpointStillIs(t *testing.T) {
	// client_url (nats://127.0.0.1:4222) is still loopback, but the
	// listener itself was pointed elsewhere without updating it.
	resolved := validateFixture(t, "host: 0.0.0.0\nport: 4222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")

	if err := ValidateDevelopmentPosture(resolved); err == nil {
		t.Fatal("ValidateDevelopmentPosture() = nil, want an error when the listener leaves loopback but client_url does not")
	}
}

func TestValidateDevelopmentPostureRejectsStoreDirEscapingBrokerDir(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: 4222\njetstream {\n  store_dir: \"../../escape\"\n}\n")

	if err := ValidateDevelopmentPosture(resolved); err == nil {
		t.Fatal("ValidateDevelopmentPosture() = nil, want an error when store_dir resolves outside .qunerve/broker/")
	}
}

// TestValidateDevelopmentPostureAllowsNonLoopbackWhenEndpointAgrees proves
// the loopback check is relative to the project's own declared endpoint,
// not an absolute requirement: a project deliberately pointed at a
// non-loopback host (a container's own DNS name, for instance) is not
// held to a loopback listener.
func TestValidateDevelopmentPostureAllowsNonLoopbackWhenEndpointAgrees(t *testing.T) {
	dir := t.TempDir()
	writeProjectFiles(t, dir, "", "", project.SecurityNone, "nats://nats:4222")
	writeBrokerConf(t, dir, "host: 0.0.0.0\nport: 4222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")

	resolved, err := project.Load(dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := WriteEffectiveConfig(resolved); err != nil {
		t.Fatalf("WriteEffectiveConfig: %v", err)
	}

	if err := ValidateDevelopmentPosture(resolved); err != nil {
		t.Fatalf("ValidateDevelopmentPosture() = %v, want success when the listener and a non-loopback client_url agree", err)
	}
}

// TestValidateDevelopmentPostureIgnoresPostLoadMutationOfClientURL proves
// the function validates against BrokerRenderSnapshot's sealed ClientURL,
// not resolved.Deployment.Broker.ClientURL: the latter is an ordinary
// mutable Go struct field a caller can reassign after Load returns,
// exactly the reason RenderEffectiveConfig never reads Resolved's exported
// fields either. A broker.conf that matches the real, unmodified
// client_url must still pass even after an attempted after-the-fact
// mismatch through the mutable field.
func TestValidateDevelopmentPostureIgnoresPostLoadMutationOfClientURL(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: 4222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")

	resolved.Deployment.Broker.ClientURL = "nats://127.0.0.1:9999" // the attempted mismatch

	if err := ValidateDevelopmentPosture(resolved); err != nil {
		t.Fatalf("ValidateDevelopmentPosture() = %v, want success — mutating Resolved.Deployment after Load must not affect validation", err)
	}
}

// TestValidateDevelopmentPostureRejectsSymlinkedStoreDirEscape proves the
// store_dir containment check follows where a symlink actually leads, not
// just how the path reads: a store_dir that is lexically beneath
// .qunerve/broker/ but resolves, through a symlink, to a directory
// entirely outside the project must still be refused.
func TestValidateDevelopmentPostureRejectsSymlinkedStoreDirEscape(t *testing.T) {
	dir := t.TempDir()
	writeProjectFiles(t, dir, "", "", project.SecurityNone, "nats://127.0.0.1:4222")
	writeBrokerConf(t, dir, "host: 127.0.0.1\nport: 4222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")

	outside := t.TempDir()
	brokerDir := filepath.Join(dir, ".qunerve", "broker")
	if err := os.MkdirAll(brokerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(brokerDir, "jetstream")); err != nil {
		t.Fatal(err)
	}

	resolved, err := project.Load(dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := WriteEffectiveConfig(resolved); err != nil {
		t.Fatalf("WriteEffectiveConfig: %v", err)
	}

	if err := ValidateDevelopmentPosture(resolved); err == nil {
		t.Fatal("ValidateDevelopmentPosture() = nil, want an error when store_dir resolves, through a symlink, outside .qunerve/broker/")
	}
}

// TestValidateDevelopmentPostureLoopbackCheckIsCaseInsensitive covers both
// directions of hostname case-folding: an uppercase LOCALHOST in
// client_url must still be recognized as loopback (so the listener-host
// violation below is still caught, not silently waved through because the
// comparison was case-sensitive), and an uppercase LOCALHOST as the
// listener host must itself be accepted as loopback.
func TestValidateDevelopmentPostureLoopbackCheckIsCaseInsensitive(t *testing.T) {
	t.Run("uppercase client_url host still counts as loopback", func(t *testing.T) {
		dir := t.TempDir()
		writeProjectFiles(t, dir, "", "", project.SecurityNone, "nats://LOCALHOST:4222")
		writeBrokerConf(t, dir, "host: 0.0.0.0\nport: 4222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")

		resolved, err := project.Load(dir, project.BrokerScope(), time.Now())
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if err := WriteEffectiveConfig(resolved); err != nil {
			t.Fatalf("WriteEffectiveConfig: %v", err)
		}

		if err := ValidateDevelopmentPosture(resolved); err == nil {
			t.Fatal("ValidateDevelopmentPosture() = nil, want an error — uppercase LOCALHOST must still be recognized as loopback")
		}
	})

	t.Run("uppercase listener host is accepted as loopback", func(t *testing.T) {
		dir := t.TempDir()
		writeProjectFiles(t, dir, "", "", project.SecurityNone, "nats://127.0.0.1:4222")
		writeBrokerConf(t, dir, "host: LOCALHOST\nport: 4222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")

		resolved, err := project.Load(dir, project.BrokerScope(), time.Now())
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if err := WriteEffectiveConfig(resolved); err != nil {
			t.Fatalf("WriteEffectiveConfig: %v", err)
		}

		if err := ValidateDevelopmentPosture(resolved); err != nil {
			t.Fatalf("ValidateDevelopmentPosture() = %v, want success — uppercase LOCALHOST is still loopback", err)
		}
	})
}

// TestValidateDevelopmentPostureDefaultsThePortWhenClientURLOmitsOne
// proves a bare client_url (no explicit port) is checked against NATS's
// own well-known default client port, the same way a NATS client resolves
// the same URL — not against a zero port that would never match anything.
func TestValidateDevelopmentPostureDefaultsThePortWhenClientURLOmitsOne(t *testing.T) {
	dir := t.TempDir()
	writeProjectFiles(t, dir, "", "", project.SecurityNone, "nats://127.0.0.1")
	writeBrokerConf(t, dir, "host: 127.0.0.1\nport: 4222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")

	resolved, err := project.Load(dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := WriteEffectiveConfig(resolved); err != nil {
		t.Fatalf("WriteEffectiveConfig: %v", err)
	}

	if err := ValidateDevelopmentPosture(resolved); err != nil {
		t.Fatalf("ValidateDevelopmentPosture() = %v, want success against the default NATS port", err)
	}
}
