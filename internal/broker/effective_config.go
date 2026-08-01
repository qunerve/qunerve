package broker

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nats-io/nats-server/v2/conf"

	"github.com/qunerve/qunerve/internal/auth/layout"
	"github.com/qunerve/qunerve/internal/core/payload"
	"github.com/qunerve/qunerve/internal/project"
)

// forbiddenConfigKeys are the security-mode-owned top-level NATS
// configuration keys: broker/broker.conf may never declare them, since
// the project's security mode — not the user's own file — decides
// whether they exist at all. NATS configuration
// keys are case-insensitive, so these are matched in lower case against
// case-normalized keys from the real parser's output, never against the
// source text directly.
var forbiddenConfigKeys = map[string]bool{
	"tls": true, "operator": true, "system_account": true,
	"resolver": true, "resolver_preload": true, "authorization": true, "accounts": true,
	// max_payload is generated from the deployment's max_payload_bytes.
	// The runtime resolves its own limit against what the broker
	// advertises, so a value declared here would put the runtime's stated
	// limit and the broker's enforced one out of agreement.
	"max_payload": true,
}

// generatedFrom names the deployment setting a forbidden key is generated
// from, for keys the runtime owns for reasons other than security. Reporting
// only that a key is forbidden leaves an operator with a value to remove and
// nowhere to put it.
var generatedFrom = map[string]string{
	"max_payload": "broker.max_payload_bytes",
}

// ErrForbiddenConfigKey reports that broker/broker.conf declares a key the
// project's security mode or the runtime itself owns.
var ErrForbiddenConfigKey = errors.New("broker.conf declares a runtime-owned key")

// checkNoForbiddenKeys parses confPath with the real NATS server
// configuration parser and inspects only its top-level, case-normalized
// keys. It parses the file, not a string of its already-read content:
// broker.conf may itself `include` another file by a path relative to its
// own directory, and only a file-context parse (conf.ParseFileWithChecks)
// resolves that relative to confPath's directory rather than to some
// unrelated base — a string-only parse has no directory to resolve
// against at all, which would either fail outright or, worse, silently
// resolve nothing and hide a forbidden key inside the included file
// entirely. A private lexical approximation would separately miss a
// forbidden key written in another case (NATS configuration keys are
// case-insensitive, so "TLS {}" is the same key as "tls {}") and falsely
// reject a legitimate key that merely contains one of these names nested
// inside a block the user owns — the real parser's structure is what
// tells top-level from nested apart.
func checkNoForbiddenKeys(confPath string) error {
	parsed, err := conf.ParseFileWithChecks(confPath)
	if err != nil {
		return fmt.Errorf("%s: %w", confPath, err)
	}
	for key := range parsed {
		k := strings.ToLower(key)
		if !forbiddenConfigKeys[k] {
			continue
		}
		if replacement, ok := generatedFrom[k]; ok {
			return fmt.Errorf("%w: %s declares %q, which the runtime generates from %s",
				ErrForbiddenConfigKey, confPath, key, replacement)
		}
		return fmt.Errorf("%w: %s declares %q, which the project's security mode owns",
			ErrForbiddenConfigKey, confPath, key)
	}
	return nil
}

// RenderEffectiveConfig composes broker/broker.conf with the generated
// security fragment, producing the exact bytes that belong at
// .qunerve/run/broker-effective.conf: an
// include of the tracked, user-owned file (relative to .qunerve/run/ —
// see the note on include path resolution below), followed — under
// auth: required — by the tls, operator, system_account, and resolver
// stanzas rendered from the resolved deployment's verified broker posture
// and the normative layout (ca_file/verify only when the policy requires
// client authentication). Under auth: none, the include and max_payload
// alone; the project has no security material to render.
//
// max_payload is emitted under both modes. It is not security material:
// the runtime resolves its own payload limit against what the connected
// broker advertises, so a broker left on its built-in default would cap
// every deployment regardless of security posture.
//
// It renders exclusively from resolved.BrokerRenderSnapshot(), never from
// Resolved's own exported fields: those are ordinary mutable Go struct
// fields a caller could reassign after Load returns — including flipping
// Insecure to true on an otherwise-secured Resolved to suppress security
// rendering entirely — while the snapshot is sealed, captured once by
// Load, and copied out by value. This function never opens
// broker/keypair/server-key.pem — only its path is referenced, for the
// NATS server process (not this call, and not project-side code at all)
// to open.
func RenderEffectiveConfig(resolved *project.Resolved) ([]byte, error) {
	snap := resolved.BrokerRenderSnapshot()

	confPath := filepath.Join(snap.ProjectDir, "broker", "broker.conf")
	if err := checkNoForbiddenKeys(confPath); err != nil {
		return nil, err
	}

	// The include path is relative to .qunerve/run/ — where this render
	// always ends up published — not absolute. nats-server's own config
	// parser resolves an include path with filepath.Join(dir-of-the-file-
	// containing-it, includePath), unconditionally, even when includePath
	// is already absolute; Go's filepath.Join does not special-case an
	// absolute second argument, so an absolute include here would resolve
	// to a doubled, nonexistent path once nats-server parses the
	// published file. Every other path this function emits (cert_file,
	// key_file, operator, resolver.dir) is an ordinary string value, not
	// an include directive, and nats-server's own option processing does
	// accept those as absolute paths correctly.
	runDir := NewWorkspaceAt(snap.ProjectDir, snap.StateRoot).RunDir()
	relConfPath, err := filepath.Rel(runDir, confPath)
	if err != nil {
		return nil, fmt.Errorf("relate %s to %s: %w", confPath, runDir, err)
	}

	includeLine := fmt.Sprintf("include %s\n", quoteConfString(relConfPath))

	// max_payload is emitted under both auth modes, unlike the security
	// stanzas below: the runtime resolves its own payload limit against
	// what the broker advertises, so a broker left on its built-in default
	// would silently cap every deployment regardless of security posture.
	// The allowance is what the runtime sends beside the payload, so the
	// broker accepts exactly the messages the runtime will emit.
	limits := fmt.Sprintf("max_payload: %d\n",
		snap.MaxPayloadBytes+payload.EnvelopeAllowance)

	if snap.Insecure {
		return []byte(includeLine + "\n" + limits), nil
	}

	dep := layout.NewBundle(snap.Root)

	var fragment bytes.Buffer
	fragment.WriteString(limits)
	fragment.WriteString("\n")
	fragment.WriteString("tls {\n")
	fmt.Fprintf(&fragment, "  cert_file: %s\n", quoteConfString(dep.BrokerKeypair().Cert()))
	fmt.Fprintf(&fragment, "  key_file: %s\n", quoteConfString(dep.BrokerKeypair().Key()))
	if snap.ClientAuthRequired {
		fmt.Fprintf(&fragment, "  ca_file: %s\n", quoteConfString(dep.TrustCA()))
		fragment.WriteString("  verify: true\n")
	}
	fragment.WriteString("}\n\n")
	fmt.Fprintf(&fragment, "operator: %s\n", quoteConfString(dep.BrokerOperatorJWT()))
	fmt.Fprintf(&fragment, "system_account: %s\n\n", quoteConfString(snap.SystemAccount))
	fragment.WriteString("resolver {\n")
	fragment.WriteString("  type: full\n")
	fmt.Fprintf(&fragment, "  dir: %s\n", quoteConfString(dep.BrokerAccountsDir()))
	fragment.WriteString("  allow_delete: false\n")
	fragment.WriteString("}\n")

	// The rendered security fragment must itself be valid NATS
	// configuration syntax before it is ever written to disk — checked
	// with the same real parser, not merely assembled and hoped for.
	// Validated on its own, without the include line: conf.Parse resolves
	// include paths relative to a file context this in-memory render has
	// none of, which is orthogonal to whether the fragment this function
	// actually generates is syntactically valid.
	if _, err := conf.Parse(fragment.String()); err != nil {
		return nil, fmt.Errorf("rendered effective configuration is invalid: %w", err)
	}

	var buf bytes.Buffer
	buf.WriteString(includeLine)
	buf.WriteString("\n# Rendered from broker-auth.yaml and the normative layout.\n")
	buf.Write(fragment.Bytes())
	return buf.Bytes(), nil
}

// WriteEffectiveConfig renders and atomically publishes
// .qunerve/run/broker-effective.conf, replacing any previous render — this
// file is a generated runtime artifact regenerated on every call, unlike
// the project's own auth.yaml binding, which is never replaced.
func WriteEffectiveConfig(resolved *project.Resolved) error {
	body, err := RenderEffectiveConfig(resolved)
	if err != nil {
		return err
	}
	snap := resolved.BrokerRenderSnapshot()
	ws := NewWorkspaceAt(snap.ProjectDir, snap.StateRoot)
	runDir := ws.RunDir()
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", runDir, err)
	}
	if err := os.Chmod(runDir, 0o700); err != nil {
		return fmt.Errorf("set permissions on %s: %w", runDir, err)
	}
	return writeTempThenRename(ws.EffectiveConfigPath(), body, 0o600)
}

// ComputeCurrentConfigDigest renders resolved's effective configuration
// and computes its digest without publishing it — unlike
// WriteEffectiveConfig, it never touches broker-effective.conf itself.
// This is what a read-only caller with no reason to hold
// internal/broker.Lock (an ordinary `broker status`'s drift check, most
// notably) uses instead: it lets a concurrent `broker start`/`restart` —
// which does hold that lock across its own WriteEffectiveConfig call —
// proceed without a status query racing it over the same file.
//
// It still writes a throwaway file, briefly: the real NATS configuration
// parser resolves RenderEffectiveConfig's own include relative to the
// directory the file that contains it lives in, so the digest can only
// be computed by actually parsing a file, and that file must live in the
// same directory broker-effective.conf itself does
// (Workspace.RunDir()) for the include to resolve to the same
// broker/broker.conf a real start would use. The file is removed before
// this function returns, success or failure.
func ComputeCurrentConfigDigest(resolved *project.Resolved) (string, error) {
	body, err := RenderEffectiveConfig(resolved)
	if err != nil {
		return "", err
	}
	snap := resolved.BrokerRenderSnapshot()
	ws := NewWorkspaceAt(snap.ProjectDir, snap.StateRoot)
	f, err := os.CreateTemp(ws.RunDir(), ".broker-effective-check-*.conf")
	if err != nil {
		return "", fmt.Errorf("create temporary digest-check file: %w", err)
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath) //nolint:errcheck // best-effort cleanup
	if _, err := f.Write(body); err != nil {
		f.Close() //nolint:errcheck // already failing
		return "", fmt.Errorf("write %s: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close %s: %w", tmpPath, err)
	}
	_, digest, err := conf.ParseFileWithChecksDigest(tmpPath)
	if err != nil {
		return "", fmt.Errorf("%s: %w", tmpPath, err)
	}
	return digest, nil
}

func quoteConfString(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `\'`) + "'"
}

// writeTempThenRename writes data to a freshly created, uniquely named
// file beside path and renames it into place, replacing whatever was
// there — correct here because the effective configuration is a generated
// artifact regenerated on every call, never a binding another invocation
// might be racing to create for the first time.
func writeTempThenRename(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temporary file in %s: %w", dir, err)
	}
	tmp := f.Name()
	renamed := false
	defer func() {
		if !renamed {
			os.Remove(tmp)
		}
	}()

	if err := f.Chmod(mode); err != nil {
		f.Close()
		return fmt.Errorf("set permissions on %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("rename %s to %s: %w", tmp, path, err)
	}
	renamed = true
	return nil
}
