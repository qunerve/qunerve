package broker

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/nats-io/nats-server/v2/conf"

	"github.com/qunerve/qunerve/internal/auth/layout"
	"github.com/qunerve/qunerve/internal/project"
)

// Workspace is the path accessor for a project's own generated broker
// artifacts — the `.qunerve/broker/` and `.qunerve/run/` trees —
// mirroring internal/auth/layout's Bundle accessor pattern on
// the domain side. It never resolves security material and performs no
// I/O; it only names paths, the same way every other accessor in this
// codebase's layout types does. Launch identifiers, PID tracking, and
// stale-vs-live judgment belong to internal/infra/cliprocess's own typed
// registration, not here — Workspace is purely the filesystem layout
// underneath them.
type Workspace struct {
	projectDir string
	stateRoot  string
}

// NewWorkspace returns the Workspace rooted at projectDir, which must
// already be an absolute, resolved project directory (the same
// BrokerRenderSnapshot.ProjectDir every other broker-package function
// takes as its own root).
func NewWorkspace(projectDir string) Workspace {
	return NewWorkspaceAt(projectDir, filepath.Join(projectDir, ".qunerve"))
}

// NewWorkspaceAt returns the workspace for projectDir using the resolved,
// caller-supplied state root. Production callers receive stateRoot from a
// sealed project resolution; NewWorkspace exists for standalone compatibility
// and tests only.
func NewWorkspaceAt(projectDir, stateRoot string) Workspace {
	return Workspace{projectDir: projectDir, stateRoot: stateRoot}
}

// ProjectDir is the project root Workspace was constructed with.
func (w Workspace) ProjectDir() string { return w.projectDir }

// StateRoot is the resolved directory that holds this workspace's mutable
// broker and run artifacts.
func (w Workspace) StateRoot() string { return w.stateRoot }

// BrokerDir is `.qunerve/broker/`: JetStream storage and the process
// supervisor's own log and PID file.
func (w Workspace) BrokerDir() string { return filepath.Join(w.stateRoot, "broker") }

// JetStreamDir is `.qunerve/broker/jetstream/`, matching the default
// store_dir internal/project.New seeds into a fresh project's
// broker/broker.conf.
func (w Workspace) JetStreamDir() string { return filepath.Join(w.BrokerDir(), "jetstream") }

// LogPath is `.qunerve/broker/broker.log`: the append-only log holding
// NATS server events and Qunerve lifecycle diagnostics for the lifetime
// of the registered broker instance.
func (w Workspace) LogPath() string { return filepath.Join(w.BrokerDir(), "broker.log") }

// PIDPath is `.qunerve/broker/broker.pid`: a best-effort, purely
// informational record of the last broker child's PID for an operator
// inspecting the filesystem directly (`cat broker.pid`) — never the
// authoritative liveness or ownership record, which is always
// cliprocess's own registration (`qunerve broker status`). RunChild
// removes it, if it still names its own PID, on every graceful exit path
// (internal/broker/child.go's removePIDFileIfMatches); a hard kill
// (SIGKILL, a crash) still leaves it behind naming a PID that is no
// longer running, since nothing survives to remove it in that case.
// Callers must never treat this file's mere presence, or the PID it
// names, as evidence the broker is currently running.
func (w Workspace) PIDPath() string { return filepath.Join(w.BrokerDir(), "broker.pid") }

// RunDir is `.qunerve/run/`: generated runtime artifacts regenerated on
// every start, never the durable state BrokerDir holds. Not to be
// confused with internal/infra/cliprocess's own run directory
// (cliprocess.BaseDir, rooted at the user's home directory) — the two
// share a name by coincidence, not by sharing a path; this one is always
// project-relative.
func (w Workspace) RunDir() string { return filepath.Join(w.stateRoot, "run") }

// EffectiveConfigPath is `.qunerve/run/broker-effective.conf`.
func (w Workspace) EffectiveConfigPath() string {
	return filepath.Join(w.RunDir(), "broker-effective.conf")
}

// ControlSocketPath is `.qunerve/run/broker.sock`.
func (w Workspace) ControlSocketPath() string { return filepath.Join(w.RunDir(), "broker.sock") }

// LockPath is `.qunerve/broker/.lock`: the file Lock flocks for the
// duration of one `broker start`/`stop`/`restart` invocation, so a
// concurrent command against the same project can never interleave with
// it. It lives under BrokerDir, not RunDir, since the lock must survive
// RunDir being regenerated mid-sequence (WriteEffectiveConfig replaces
// broker-effective.conf while the lock is held).
func (w Workspace) LockPath() string { return filepath.Join(w.BrokerDir(), ".lock") }

// SecurityIdentityPath is `.qunerve/broker/security-identity`: the
// recorded DeploymentSecurityIdentity CheckDeploymentSecurityIdentity
// compares every start against. It lives under BrokerDir, the same
// durable tree JetStreamDir does — never under RunDir, which is
// regenerated on every start and would lose the record exactly when it
// matters most.
func (w Workspace) SecurityIdentityPath() string {
	return filepath.Join(w.BrokerDir(), "security-identity")
}

// ConfigDigest returns a stable digest of the fully processed effective
// configuration — the "configuration digest" the parent records at
// registration and presents on every control-socket request, so a
// handshake against a launch started from a different configuration (an
// edit between claim and connect, for instance) is detectable rather
// than silently accepted.
//
// It delegates to conf.ParseFileWithChecksDigest — the same real NATS
// configuration parser used everywhere else in this package (checkNoForbiddenKeys,
// ValidateDevelopmentPosture, NewService) — rather than hashing raw file
// bytes: the parser fully resolves every `include` (including one nested
// inside broker.conf itself, not merely the one broker-effective.conf
// names directly) before computing the digest, so an edit to any file
// that actually affects the running configuration changes this value.
// Hashing broker-effective.conf's own bytes alone would miss such a
// nested-include edit entirely; hashing it plus only the one file it
// names directly (an earlier version of this function) would still miss
// an include nested inside *that* file. Digesting the parser's fully
// resolved output has neither gap.
func ConfigDigest(ws Workspace) (string, error) {
	_, digest, err := conf.ParseFileWithChecksDigest(ws.EffectiveConfigPath())
	if err != nil {
		return "", fmt.Errorf("%s: %w", ws.EffectiveConfigPath(), err)
	}
	return digest, nil
}

// DeploymentSecurityIdentity derives the identity stored JetStream data
// is tied to: "none" for an unsecured project, or a digest of the bound
// domain's trust anchor, operator JWT, system account JWT, and deployment
// account JWT for a secured one. It reads only public trust material
// already on the project-side read path (internal/project.Load itself
// opens all four while resolving BrokerScope) — never
// broker/keypair/server-key.pem or anything under a security domain's
// authority/ subtree. Reissuing the operator, rebinding to a different
// domain, replacing either account, or switching between security:
// required and auth: none each change this value, which is exactly
// what should make startup refuse to open existing data recorded under a
// different identity instead of silently mixing the two.
//
// The deployment account — distinct from the system account, and the one
// that actually owns QUNERVE_EVENTS/qunerve-state/qunerve-routes/
// qunerve-control and the credentials issued under it — is included
// precisely so a coordinated replacement of the deployment account and
// its credentials under an otherwise-unchanged operator still changes
// this identity; hashing only the system account JWT would miss that
// replacement entirely.
func DeploymentSecurityIdentity(snap project.BrokerRenderSnapshot) (string, error) {
	if snap.Insecure {
		return "none", nil
	}
	dep := layout.NewBundle(snap.Root)
	sysAcctPath, err := dep.BrokerAccountJWT(snap.SystemAccount)
	if err != nil {
		return "", err
	}
	deployAcctPath, err := dep.BrokerAccountJWT(snap.DeploymentAccount)
	if err != nil {
		return "", err
	}

	h := sha256.New()
	fields := []struct {
		label string
		path  string
	}{
		{"trust-ca", dep.TrustCA()},
		{"operator-jwt", dep.BrokerOperatorJWT()},
		{"system-account-jwt", sysAcctPath},
		{"deployment-account-jwt", deployAcctPath},
	}
	for _, f := range fields {
		data, err := os.ReadFile(f.path)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", f.path, err)
		}
		hashLabeledField(h, f.label, data)
	}
	return "required:" + hex.EncodeToString(h.Sum(nil)), nil
}

// hashLabeledField feeds label and data into h as one domain-separated,
// length-framed unit: the label (itself length-prefixed) followed by
// data's own length, then data. Plain concatenation of several fields
// into one hash (h.Write(a); h.Write(b)) is ambiguous — h.Write("ab") and
// h.Write("a") + h.Write("b") produce the same digest, so a boundary
// shift between two fields (or two fields swapping which is which) could
// silently agree with a different combination. Prefixing every field
// with its own label and length removes that ambiguity: no sequence of
// (label, data) pairs can be reinterpreted as a different sequence.
func hashLabeledField(h hash.Hash, label string, data []byte) {
	writeLengthFramed(h, []byte(label))
	writeLengthFramed(h, data)
}

func writeLengthFramed(h hash.Hash, b []byte) {
	var lenBuf [8]byte
	binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
	h.Write(lenBuf[:]) //nolint:errcheck // hash.Hash.Write never returns an error
	h.Write(b)         //nolint:errcheck // hash.Hash.Write never returns an error
}

// ErrTrustStorageMismatch reports that stored JetStream data exists under
// a deployment security identity different from the one this start would
// run under: if that identity has changed while data exists, startup must
// fail with a trust/storage mismatch diagnostic instead of silently
// opening existing data under a different security domain.
var ErrTrustStorageMismatch = errors.New("broker: stored JetStream data was recorded under a different deployment security identity")

// CheckDeploymentSecurityIdentity compares snap's current
// DeploymentSecurityIdentity against the one recorded at
// ws.SecurityIdentityPath() from this broker's last start, refusing to
// proceed only when they disagree AND JetStream data already exists
// under ws.JetStreamDir() — reissuing the operator, rebinding to a
// different domain, or switching between auth: required and
// auth: none each change the identity, and none of those should be
// allowed to silently open data a different, prior identity created.
//
// When no marker is recorded yet — a first-ever start, or JetStream data
// that predates this check's own introduction — the current identity is
// simply recorded rather than treated as a mismatch: there is no prior
// identity to have disagreed with, and refusing every project's very
// first start would defeat the point. The same recording happens when a
// mismatch is found but no data exists yet to protect: nothing has run
// under the old identity, so there is nothing unsafe about adopting the
// current one going forward.
func CheckDeploymentSecurityIdentity(ws Workspace, snap project.BrokerRenderSnapshot) error {
	current, err := DeploymentSecurityIdentity(snap)
	if err != nil {
		return err
	}

	path := ws.SecurityIdentityPath()
	recorded, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		hasData, dataErr := jetstreamDataExists(ws)
		if dataErr != nil {
			return dataErr
		}
		if hasData {
			// Real JetStream data exists with no recorded identity at
			// all — this predates the identity ever being tracked, or a
			// tracked marker was lost. Either way, adopting the current
			// identity here would be silently opening existing data
			// under a possibly different security domain: there is no
			// way to know what identity that data actually belongs to.
			// This must be resolved through an explicit migration, not
			// an automatic first-touch recording.
			return fmt.Errorf("%w: %s holds JetStream data with no recorded deployment security identity at %s — this requires an explicit migration, not an automatic first start",
				ErrTrustStorageMismatch, ws.JetStreamDir(), path)
		}
		return recordDeploymentSecurityIdentity(path, current)
	case err != nil:
		return fmt.Errorf("read %s: %w", path, err)
	}

	if string(recorded) == current {
		return nil
	}

	hasData, err := jetstreamDataExists(ws)
	if err != nil {
		return err
	}
	if hasData {
		return fmt.Errorf("%w: recorded %q, current %q — %s", ErrTrustStorageMismatch, recorded, current, path)
	}
	return recordDeploymentSecurityIdentity(path, current)
}

// recordDeploymentSecurityIdentity publishes identity to path atomically
// (write-temp-then-rename, with an fsync of the temporary file before the
// rename) via writeTempThenRename — the same publish primitive
// WriteEffectiveConfig uses — so a crash mid-write can never leave a
// truncated or partially written marker for a later start to read.
func recordDeploymentSecurityIdentity(path, identity string) error {
	if err := os.MkdirAll(filepath.Dir(path), layout.DirMode); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	return writeTempThenRename(path, []byte(identity), 0o600)
}

// jetstreamDataExists reports whether ws.JetStreamDir() holds any files —
// the signal that some prior start already ran (and wrote real state)
// under whatever identity was recorded then, as opposed to a directory
// that simply does not exist yet (a project that has never started its
// broker at all).
func jetstreamDataExists(ws Workspace) (bool, error) {
	entries, err := os.ReadDir(ws.JetStreamDir())
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", ws.JetStreamDir(), err)
	}
	return len(entries) > 0, nil
}

// LifecycleLogger writes Qunerve's own lifecycle diagnostics — RunChild's
// startup, readiness, and shutdown messages — to the broker's log,
// redacted the same way NewService's own NATS logger already redacts
// server events, so no message sharing that log's underlying writer ever
// escapes redaction just because it originated in this process instead
// of nats-server. This is the Qunerve half of the log's "typed log
// metadata": NATS server events and Qunerve lifecycle diagnostics sharing
// one append-only stream.
type LifecycleLogger struct {
	out io.Writer
}

// NewLifecycleLogger wraps out, the same writer NewService's own
// redacting NATS logger is installed against, so both halves of the log
// interleave in one append-only stream.
func NewLifecycleLogger(out io.Writer) LifecycleLogger {
	return LifecycleLogger{out: out}
}

// Printf writes one redacted, timestamped lifecycle line.
func (l LifecycleLogger) Printf(format string, v ...any) {
	fmt.Fprintf(l.out, "LIFECYCLE %s: %s\n", time.Now().UTC().Format(time.RFC3339), redact(fmt.Sprintf(format, v...)))
}
