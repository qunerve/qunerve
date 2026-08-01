package broker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/conf"

	"github.com/qunerve/qunerve/internal/auth/workspace"
	"github.com/qunerve/qunerve/internal/core/payload"
	"github.com/qunerve/qunerve/internal/project"
)

// projectFixture is a real domain (created through the production
// workspace package, exactly as `qunerve auth new` would) plus a
// hand-assembled project bound to it — mirroring internal/project's own
// fixture, duplicated here rather than exported from it: building
// fixtures through the production workspace package in a _test.go file
// does not cross the project-side import boundary the way a production
// import would.
type projectFixture struct {
	dir    string
	domain string
}

func newProjectFixture(t *testing.T, policy workspace.Policy) projectFixture {
	t.Helper()
	domainRoot := filepath.Join(t.TempDir(), "example-security")
	if err := workspace.Create(workspace.CreateOptions{
		Name: "example-security", Root: domainRoot, Policy: policy,
	}); err != nil {
		t.Fatalf("Create domain: %v", err)
	}

	projectDir := t.TempDir()
	depRoot := filepath.Join(domainRoot, "bundle")
	writeProjectFiles(t, projectDir, depRoot, "example-security", project.AuthRequired, "tls://127.0.0.1:4222")

	return projectFixture{dir: projectDir, domain: domainRoot}
}

func writeProjectFiles(t *testing.T, projectDir, root, domainName string, mode project.AuthMode, clientURL string) {
	t.Helper()
	qunerveYAML := "version: 1\nname: example\nauth: " + string(mode) + "\nbroker:\n  client_url: " + clientURL + "\n"
	if err := os.WriteFile(filepath.Join(projectDir, "qunerve.yaml"), []byte(qunerveYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if mode == project.AuthRequired {
		securityYAML := "version: 1\ndomain: " + domainName + "\nroot: " + root + "\n"
		if err := os.WriteFile(filepath.Join(projectDir, "auth.yaml"), []byte(securityYAML), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func writeBrokerConf(t *testing.T, projectDir, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(projectDir, "broker"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(projectDir, "broker", "broker.conf"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func TestRenderEffectiveConfigUnderSecurityNoneIsIncludeOnly(t *testing.T) {
	dir := t.TempDir()
	writeProjectFiles(t, dir, "", "unused", project.AuthNone, "nats://127.0.0.1:4222")
	writeBrokerConf(t, dir, "host: 127.0.0.1\nport: 4222\n")

	r, err := project.Load(dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	body, err := RenderEffectiveConfig(r)
	if err != nil {
		t.Fatalf("RenderEffectiveConfig: %v", err)
	}
	s := string(body)
	// Relative to .qunerve/run/, not absolute: nats-server's own config
	// parser resolves an include path by joining it onto the directory of
	// the file that contains it, unconditionally, so an absolute include
	// here would resolve to a doubled, nonexistent path once nats-server
	// actually parses the published file.
	if !strings.Contains(s, "include") || !strings.Contains(s, filepath.Join("..", "..", "broker", "broker.conf")) {
		t.Errorf("missing a relative include of broker.conf: %s", s)
	}
	for _, forbidden := range []string{"tls {", "operator:", "system_account:", "resolver {"} {
		if strings.Contains(s, forbidden) {
			t.Errorf("auth: none rendered %q, want none", forbidden)
		}
	}
	// max_payload is not security material: the runtime resolves its own
	// limit against what the broker advertises, so a broker left on its
	// built-in default would cap every deployment under either auth mode.
	if !strings.Contains(s, "max_payload:") {
		t.Errorf("auth: none omitted max_payload: %s", s)
	}
}

// The generated max_payload must clear the deployment's payload limit by
// the runtime's envelope allowance: the broker has to accept the whole
// message, not just its payload.
func TestRenderEffectiveConfigSetsMaxPayloadFromTheDeploymentLimit(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\n")

	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	body, err := RenderEffectiveConfig(r)
	if err != nil {
		t.Fatalf("RenderEffectiveConfig: %v", err)
	}
	want := fmt.Sprintf("max_payload: %d",
		payload.DefaultConfiguredPayloadBytes+payload.EnvelopeAllowance)
	if !strings.Contains(string(body), want) {
		t.Errorf("rendered config lacks %q:\n%s", want, body)
	}
}

func TestRenderEffectiveConfigWithoutClientAuthOmitsCAAndVerify(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy()) // client_auth_required: false
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\n")

	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	body, err := RenderEffectiveConfig(r)
	if err != nil {
		t.Fatalf("RenderEffectiveConfig: %v", err)
	}
	s := string(body)
	for _, want := range []string{"tls {", "cert_file:", "key_file:", "operator:", "system_account:", "resolver {", "dir:"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	for _, absent := range []string{"ca_file:", "verify:"} {
		if strings.Contains(s, absent) {
			t.Errorf("client_auth_required: false rendered %q, want absent:\n%s", absent, s)
		}
	}
}

func TestRenderEffectiveConfigWithClientAuthIncludesCAAndVerify(t *testing.T) {
	f := newProjectFixture(t, workspace.Policy{ClientAuthRequired: true, PeeringIdentities: true})
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\n")

	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	body, err := RenderEffectiveConfig(r)
	if err != nil {
		t.Fatalf("RenderEffectiveConfig: %v", err)
	}
	s := string(body)
	for _, want := range []string{"ca_file:", "verify: true"} {
		if !strings.Contains(s, want) {
			t.Errorf("client_auth_required: true missing %q in:\n%s", want, s)
		}
	}
}

func TestRenderEffectiveConfigRejectsForbiddenKeys(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"tls", "host: 127.0.0.1\ntls {\n  cert_file: \"x\"\n}\n"},
		{"TLS uppercase", "host: 127.0.0.1\nTLS {\n  cert_file: \"x\"\n}\n"},
		{"operator", "host: 127.0.0.1\noperator: \"x\"\n"},
		{"system_account", "host: 127.0.0.1\nsystem_account: \"x\"\n"},
		{"resolver", "host: 127.0.0.1\nresolver {\n  type: full\n}\n"},
		{"resolver_preload", "host: 127.0.0.1\nresolver_preload {\n}\n"},
		{"authorization", "host: 127.0.0.1\nauthorization {\n}\n"},
		{"accounts", "host: 127.0.0.1\naccounts {\n}\n"},
		{"max_payload", "host: 127.0.0.1\nmax_payload: 1048576\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProjectFixture(t, workspace.DefaultPolicy())
			writeBrokerConf(t, f.dir, tc.body)

			r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			_, err = RenderEffectiveConfig(r)
			if !errors.Is(err, ErrForbiddenConfigKey) {
				t.Fatalf("err = %v, want ErrForbiddenConfigKey", err)
			}
		})
	}
}

// A forbidden key hidden inside a file broker.conf itself includes, by a
// path relative to broker.conf's own directory, must still be caught: only
// a file-context parse (conf.ParseFileWithChecks) resolves that relative
// include against the right directory. A string-only parse has no
// directory to resolve against and would either fail outright or resolve
// nothing, silently hiding the forbidden key inside the included file.
func TestRenderEffectiveConfigDetectsForbiddenKeyInRelativeInclude(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\ninclude './extra.conf'\n")
	if err := os.WriteFile(filepath.Join(f.dir, "broker", "extra.conf"), []byte("TLS {\n  cert_file: \"x\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	_, err = RenderEffectiveConfig(r)
	if !errors.Is(err, ErrForbiddenConfigKey) {
		t.Fatalf("err = %v, want ErrForbiddenConfigKey (a forbidden key hidden behind a relative include was not detected)", err)
	}
}

// A legitimate top-level key that merely contains a forbidden name as a
// substring, or nests one inside a block the user owns, must not be
// rejected — only an actual top-level occurrence of a reserved key is a
// violation, and only the real parser's structure can tell the two apart.
func TestRenderEffectiveConfigAllowsForbiddenNamesNestedInsideUserBlocks(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\n"+
		"jetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n"+
		"my_authorization_notes {\n  authorization: \"not the reserved key, just nested here\"\n}\n")

	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := RenderEffectiveConfig(r); err != nil {
		t.Fatalf("RenderEffectiveConfig: %v", err)
	}
}

func TestRenderEffectiveConfigAllowsUserKeysThatAreNotForbidden(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")

	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := RenderEffectiveConfig(r); err != nil {
		t.Fatalf("RenderEffectiveConfig: %v", err)
	}
}

// The rendered config only ever references broker/keypair/server-key.pem
// by path — it must never be opened while rendering.
func TestRenderEffectiveConfigNeverOpensServerKeyPEM(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\n")
	keyPath := filepath.Join(f.domain, "bundle", "broker", "keypair", "server-key.pem")
	if err := os.Chmod(keyPath, 0o000); err != nil {
		t.Skipf("cannot restrict permissions on this platform: %v", err)
	}
	defer os.Chmod(keyPath, 0o600)

	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	body, err := RenderEffectiveConfig(r)
	if err != nil {
		t.Fatalf("RenderEffectiveConfig with server-key.pem unreadable: %v", err)
	}
	if !strings.Contains(string(body), "key_file:") {
		t.Error("rendered config does not reference key_file at all")
	}
}

// The real regression: nats-server's own conf package resolves an
// `include` path via filepath.Join(dir-of-the-including-file, includePath)
// unconditionally — even when includePath is already absolute, Go's
// filepath.Join does not treat that specially, so an absolute include
// resolves to a doubled, nonexistent path once nats-server actually
// parses the published file. This writes the effective configuration to
// its real location and parses it with the same function nats-server
// itself uses, proving the include resolves — not merely that
// RenderEffectiveConfig's own bytes look right.
func TestWriteEffectiveConfigIsParsableByTheRealNATSParser(t *testing.T) {
	f := newProjectFixture(t, workspace.Policy{ClientAuthRequired: true, PeeringIdentities: true})
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\njetstream {\n  store_dir: \".qunerve/broker/jetstream\"\n}\n")

	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := WriteEffectiveConfig(r); err != nil {
		t.Fatalf("WriteEffectiveConfig: %v", err)
	}

	confPath := filepath.Join(f.dir, ".qunerve", "run", "broker-effective.conf")
	if _, err := conf.ParseFileWithChecks(confPath); err != nil {
		t.Fatalf("the real NATS config parser could not parse the published effective configuration: %v", err)
	}
}

func TestWriteEffectiveConfigPublishesAtomicallyAndReplaces(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\n")

	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := WriteEffectiveConfig(r); err != nil {
		t.Fatalf("WriteEffectiveConfig: %v", err)
	}
	confPath := filepath.Join(f.dir, ".qunerve", "run", "broker-effective.conf")
	first := mustReadFile(t, confPath)
	if len(first) == 0 {
		t.Fatal("broker-effective.conf is empty")
	}

	if err := WriteEffectiveConfig(r); err != nil {
		t.Fatalf("second WriteEffectiveConfig: %v", err)
	}
	second := mustReadFile(t, confPath)
	if string(first) != string(second) {
		t.Errorf("re-render produced different content:\n%s\nvs\n%s", first, second)
	}
}

// The exploit the sealed snapshot closes: flipping a secured Resolved's
// Insecure field to true after Load must not suppress security rendering.
// Without the snapshot, RenderEffectiveConfig reading resolved.Insecure
// directly would render only the bare include line here — a broker
// started from that file would run with no TLS, no operator, no
// resolver, indistinguishable from a genuinely unsecured deployment.
func TestRenderEffectiveConfigIgnoresPostLoadMutationOfInsecure(t *testing.T) {
	f := newProjectFixture(t, workspace.DefaultPolicy())
	writeBrokerConf(t, f.dir, "host: 127.0.0.1\nport: 4222\n")

	r, err := project.Load(f.dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	r.Insecure = true // the attempted suppression

	body, err := RenderEffectiveConfig(r)
	if err != nil {
		t.Fatalf("RenderEffectiveConfig: %v", err)
	}
	s := string(body)
	for _, want := range []string{"tls {", "operator:", "system_account:", "resolver {"} {
		if !strings.Contains(s, want) {
			t.Errorf("mutating Resolved.Insecure after Load suppressed security rendering — missing %q in:\n%s", want, s)
		}
	}
}

// Binding blocker: RenderEffectiveConfig takes only a Resolved — there is
// no separate projectDir parameter a caller could supply independently, so
// the project it renders broker.conf from is always exactly the one
// resolved.ProjectDir names (set by Load itself, from the directory Load
// was called with). This test pins that ProjectDir is what actually
// appears in the rendered include line, for the specific directory this
// Resolved came from, rather than merely asserting the type shape.
// RenderEffectiveConfig must read broker.conf from resolved.ProjectDir
// specifically — proved here by planting a forbidden key in that
// project's broker.conf and confirming it is what gets read, not some
// other path a caller might otherwise have been able to substitute.
func TestRenderEffectiveConfigUsesResolvedProjectDir(t *testing.T) {
	dir := t.TempDir()
	writeProjectFiles(t, dir, "", "unused", project.AuthNone, "nats://127.0.0.1:4222")
	writeBrokerConf(t, dir, "host: 127.0.0.1\ntls {\n  cert_file: \"x\"\n}\n")

	r, err := project.Load(dir, project.BrokerScope(), time.Now())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if r.ProjectDir != dir {
		t.Fatalf("ProjectDir = %q, want %q", r.ProjectDir, dir)
	}
	_, err = RenderEffectiveConfig(r)
	if !errors.Is(err, ErrForbiddenConfigKey) {
		t.Fatalf("err = %v, want ErrForbiddenConfigKey (RenderEffectiveConfig did not read broker.conf from resolved.ProjectDir)", err)
	}
}
