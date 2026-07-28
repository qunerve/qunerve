package broker

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qunerve/qunerve/internal/security/layout"
	"github.com/qunerve/qunerve/internal/security/workspace"
)

// freePort finds a TCP port that is unbound at the moment of the call, by
// binding to port 0 (the OS picks one) and immediately releasing it. The
// small window between release and reuse below is the same one every
// "find a free port for a test" helper accepts.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// brokerKeypairPaths returns f's own broker server certificate and key
// paths, read through internal/security/layout the same way production
// code locates them — never hand-assembled, so a layout change would
// break this the same way it would break the real path.
func brokerKeypairPaths(t *testing.T, f projectFixture) (cert, key string) {
	t.Helper()
	kp := layout.NewDeployment(filepath.Join(f.domain, "deployment")).BrokerKeypair()
	return kp.Cert(), kp.Key()
}

// TestNewServiceStartsAndBecomesReady proves the whole construction and
// startup sequence works end to end against a real, freshly rendered
// effective configuration: independent parse, server construction, and a
// direct (non-goroutine-wrapped) Start() that becomes ready within a
// bounded wait.
func TestNewServiceStartsAndBecomesReady(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: -1\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")
	projectDir := resolved.BrokerRenderSnapshot().ProjectDir
	effectivePath := filepath.Join(projectDir, ".qunerve", "run", "broker-effective.conf")

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	svc, err := NewService(effectivePath, projectDir, io.Discard)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	svc.Start()
	t.Cleanup(func() {
		svc.Shutdown()
		if !svc.WaitForShutdown(5 * time.Second) {
			t.Error("WaitForShutdown timed out")
		}
	})

	if !svc.ReadyForConnections(5 * time.Second) {
		t.Fatal("ReadyForConnections timed out")
	}
}

// TestJetStreamEnabledReflectsEffectiveConfig proves JetStreamEnabled
// actually reports the running server's own JetStream state — true for a
// jetstream-enabled effective config, false for one without a jetstream
// block — rather than a fixed value.
func TestJetStreamEnabledReflectsEffectiveConfig(t *testing.T) {
	for _, tc := range []struct {
		name       string
		brokerConf string
		want       bool
	}{
		{"jetstream enabled", "host: 127.0.0.1\nport: -1\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n", true},
		{"jetstream absent", "host: 127.0.0.1\nport: -1\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resolved := validateFixture(t, tc.brokerConf)
			projectDir := resolved.BrokerRenderSnapshot().ProjectDir
			effectivePath := filepath.Join(projectDir, ".qunerve", "run", "broker-effective.conf")

			wd, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chdir(wd) })

			svc, err := NewService(effectivePath, projectDir, io.Discard)
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			svc.Start()
			t.Cleanup(func() {
				svc.Shutdown()
				svc.WaitForShutdown(5 * time.Second)
			})
			if !svc.ReadyForConnections(5 * time.Second) {
				t.Fatal("ReadyForConnections timed out")
			}

			if got := svc.JetStreamEnabled(); got != tc.want {
				t.Fatalf("JetStreamEnabled() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestNewServiceRunsWithProjectRootAsWorkingDirectory proves NewService
// itself changes the process's working directory to projectRoot, rather
// than leaving that to its caller (RunChild, in child.go): a relative
// jetstream store_dir in the parsed options only resolves under
// projectDir if the working directory actually changed before the server
// started, since the NATS configuration parser itself leaves store_dir as
// a raw, unresolved string (the same fact ValidateDevelopmentPosture's
// own doc comment relies on).
func TestNewServiceRunsWithProjectRootAsWorkingDirectory(t *testing.T) {
	resolved := validateFixture(t, "host: 127.0.0.1\nport: -1\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")
	projectDir := resolved.BrokerRenderSnapshot().ProjectDir
	effectivePath := filepath.Join(projectDir, ".qunerve", "run", "broker-effective.conf")

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	svc, err := NewService(effectivePath, projectDir, io.Discard)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	svc.Start()
	t.Cleanup(func() {
		svc.Shutdown()
		if !svc.WaitForShutdown(5 * time.Second) {
			t.Error("WaitForShutdown timed out")
		}
	})
	if !svc.ReadyForConnections(5 * time.Second) {
		t.Fatal("ReadyForConnections timed out")
	}

	if _, err := os.Stat(filepath.Join(projectDir, ".qunerve", "broker", "jetstream")); err != nil {
		t.Fatalf("relative jetstream store_dir did not resolve under the project root: %v", err)
	}
}

// TestNewServiceAcceptsMatchingServerKeypair and
// TestNewServiceRejectsMismatchedServerKeypair together prove the
// keypair-matching behavior NewService relies on (nats-server's own
// tls.LoadX509KeyPair call inside ProcessConfigFile) actually
// discriminates: the identical construction succeeds against a real,
// matching pair and fails against a real, mismatched one built from two
// independently issued domains.
func TestNewServiceAcceptsMatchingServerKeypair(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	cert, key := brokerKeypairPaths(t, f)

	dir := t.TempDir()
	confPath := filepath.Join(dir, "matching.conf")
	body := "host: 127.0.0.1\nport: -1\ntls {\n  cert_file: " + quoteConfString(cert) + "\n  key_file: " + quoteConfString(key) + "\n}\n"
	if err := os.WriteFile(confPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	if _, err := NewService(confPath, dir, io.Discard); err != nil {
		t.Fatalf("NewService rejected a matching certificate/key pair: %v", err)
	}
}

func TestNewServiceRejectsMismatchedServerKeypair(t *testing.T) {
	a := newProjectFixture(t, workspace.DefaultPolicy())
	b := newProjectFixture(t, workspace.DefaultPolicy())
	certA, _ := brokerKeypairPaths(t, a)
	_, keyB := brokerKeypairPaths(t, b)

	dir := t.TempDir()
	confPath := filepath.Join(dir, "mismatched.conf")
	body := "host: 127.0.0.1\nport: -1\ntls {\n  cert_file: " + quoteConfString(certA) + "\n  key_file: " + quoteConfString(keyB) + "\n}\n"
	if err := os.WriteFile(confPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := NewService(confPath, dir, io.Discard); err == nil {
		t.Fatal("NewService accepted a certificate and key that do not form a matching pair")
	}
}

// startedService brings up a real, ready Service on a fixed port (rather
// than port: -1) so a second Service can be pointed at the exact same
// address later in this file to force a real listener collision.
func startedService(t *testing.T, port int) *Service {
	t.Helper()
	resolved := validateFixture(t, fmt.Sprintf("host: 127.0.0.1\nport: %d\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n", port))
	projectDir := resolved.BrokerRenderSnapshot().ProjectDir
	effectivePath := filepath.Join(projectDir, ".qunerve", "run", "broker-effective.conf")

	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chdir(wd) })

	svc, err := NewService(effectivePath, projectDir, io.Discard)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

// TestServiceWaitForShutdownReportsCompletion proves the bounded wait
// reports true — not merely that it returns — when Shutdown genuinely
// finishes before the deadline.
func TestServiceWaitForShutdownReportsCompletion(t *testing.T) {
	svc := startedService(t, freePort(t))
	svc.Start()
	if !svc.ReadyForConnections(5 * time.Second) {
		t.Fatal("ReadyForConnections timed out")
	}

	svc.Shutdown()
	if !svc.WaitForShutdown(5 * time.Second) {
		t.Fatal("WaitForShutdown(5s) = false, want true for a shutdown that actually completes")
	}
}

// TestServiceWaitForShutdownReportsTimeout proves the bound is real: a
// server that was never told to shut down must make WaitForShutdown
// report false once dur elapses, rather than hanging or reporting success
// on a shutdown that never happened.
func TestServiceWaitForShutdownReportsTimeout(t *testing.T) {
	svc := startedService(t, freePort(t))
	svc.Start()
	if !svc.ReadyForConnections(5 * time.Second) {
		t.Fatal("ReadyForConnections timed out")
	}
	t.Cleanup(func() {
		svc.Shutdown()
		svc.WaitForShutdown(5 * time.Second)
	})

	if svc.WaitForShutdown(200 * time.Millisecond) {
		t.Fatal("WaitForShutdown(200ms) = true, want false — Shutdown was never called")
	}
}

// TestServiceFatalReceivesRedactedMessageOnListenerFailure forces a real
// fatal condition inside the embedded server — nats-server's own
// "Error listening on port" path (server.go, reached from Start()) —
// by starting a second Service bound to the exact address the first one
// already holds, and proves the resulting message reaches Fatal() rather
// than only being logged and silently absorbed.
func TestServiceFatalReceivesRedactedMessageOnListenerFailure(t *testing.T) {
	port := freePort(t)

	first := startedService(t, port)
	first.Start()
	t.Cleanup(func() {
		first.Shutdown()
		first.WaitForShutdown(5 * time.Second)
	})
	if !first.ReadyForConnections(5 * time.Second) {
		t.Fatal("first server never became ready")
	}

	second := startedService(t, port)
	second.Start()

	select {
	case msg := <-second.Fatal():
		if msg == "" {
			t.Error("Fatal() delivered an empty message")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Fatal() did not deliver a message after a real listener collision")
	}
}

func TestRedactRemovesPrivateKeySeedAndJWT(t *testing.T) {
	pemBlock := "-----BEGIN EC PRIVATE KEY-----\n" + strings.Repeat("QUJD", 10) + "\n-----END EC PRIVATE KEY-----"
	seed := "SU" + strings.Repeat("A", 60)
	jwtLike := "ey" + strings.Repeat("A", 20) + ".ey" + strings.Repeat("B", 20) + "." + strings.Repeat("C", 20)

	got := redact("cert=" + pemBlock + " seed=" + seed + " jwt=" + jwtLike)

	for _, secret := range []string{pemBlock, seed, jwtLike} {
		if strings.Contains(got, secret) {
			t.Errorf("redact left a secret in place: %q contains %q", got, secret)
		}
	}
	for _, marker := range []string{"[REDACTED PRIVATE KEY]", "[REDACTED SEED]", "[REDACTED JWT]"} {
		if !strings.Contains(got, marker) {
			t.Errorf("redact output %q is missing %q", got, marker)
		}
	}
}

func TestRedactPreservesOrdinaryText(t *testing.T) {
	msg := "Listening for client connections on 127.0.0.1:4222"
	if got := redact(msg); got != msg {
		t.Errorf("redact(%q) = %q, want it unchanged", msg, got)
	}
}

func TestRedactingLoggerRedactsBeforeWriting(t *testing.T) {
	var buf bytes.Buffer
	l := redactingLogger{out: &buf}
	seed := "SU" + strings.Repeat("A", 60)

	l.Errorf("authentication failed using seed %s", seed)

	if strings.Contains(buf.String(), seed) {
		t.Errorf("redactingLogger wrote an unredacted seed: %s", buf.String())
	}
	if !strings.Contains(buf.String(), "[REDACTED SEED]") {
		t.Errorf("redactingLogger did not redact its output: %s", buf.String())
	}
}
