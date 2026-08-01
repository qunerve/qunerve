package project

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/qunerve/qunerve/internal/auth/badge"
	"github.com/qunerve/qunerve/internal/auth/layout"
)

// ErrAuthBindingMissing reports an `auth: required` project with no
// auth.yaml — the ordinary state of a fresh clone that has not run
// `qunerve auth config` yet, not a corrupted project.
var ErrAuthBindingMissing = errors.New("auth binding is missing")

// ErrAuthBindingUnexpected reports an `auth: none` project that has
// an auth.yaml anyway — a contradictory declaration, refused rather than
// silently promoted.
var ErrAuthBindingUnexpected = errors.New("auth.yaml is present but auth: none")

// Kind selects what a Load call resolves beyond the common checks every
// scope shares.
type Kind int

const (
	// KindBroker resolves nothing beyond the common checks. Broker start,
	// auth cert reissue, and auth status locate broker and
	// bootstrap material themselves via the layout package and open
	// server-key.pem on their own — this loader never does, for any scope.
	KindBroker Kind = iota
	// KindSidecar resolves the named sidecar's own badge.
	KindSidecar
	// KindOperator resolves the named operator's badge.
	KindOperator
	// KindStatus resolves every declaration and every badge, reporting
	// faults rather than failing on the first one.
	KindStatus
)

func (k Kind) String() string {
	switch k {
	case KindBroker:
		return "broker"
	case KindSidecar:
		return "sidecar"
	case KindOperator:
		return "operator"
	case KindStatus:
		return "status"
	default:
		return fmt.Sprintf("Kind(%d)", int(k))
	}
}

// Scope selects what one Load call resolves, beyond the checks every call
// shares. Resolving everything on every invocation would mean a sidecar
// declared before its badge exists blocks an unrelated broker restart, so a
// command names only what it needs.
type Scope struct {
	Kind Kind
	// Name is the sidecar or operator name; ignored for KindBroker and
	// KindStatus.
	Name string
}

func BrokerScope() Scope              { return Scope{Kind: KindBroker} }
func SidecarScope(name string) Scope  { return Scope{Kind: KindSidecar, Name: name} }
func OperatorScope(name string) Scope { return Scope{Kind: KindOperator, Name: name} }
func StatusScope() Scope              { return Scope{Kind: KindStatus} }

// Resolved is what one Load call produces: the deployment's own
// configuration and, under auth: required, the resolved root, trust
// anchors, and whatever the requested scope named. Under auth: none
// every auth field is left zero — Insecure is the caller's signal to
// print an unsecured-deployment warning;
// Load itself never prints anything.
type Resolved struct {
	// ProjectDir is the exact directory this Resolved was produced from —
	// the dir argument to Load, never a value a caller supplies separately
	// afterward. A consumer needing project-relative paths (a rendered
	// broker configuration, a sidecar declaration) reads this rather than
	// accepting a directory alongside a Resolved it did not verify came
	// from that same directory.
	ProjectDir string
	Deployment DeploymentConfig
	Insecure   bool

	// Populated only when Insecure is false.
	Root    string // resolved, absolute
	Binding Binding
	Anchors Anchors
	// BrokerPosture is broker-auth.yaml's cross-checked content,
	// captured once during the common steps. A consumer that needs it —
	// rendering an effective broker configuration, for instance — reads it
	// from here rather than re-opening and re-decoding the file itself,
	// which would mean trusting a second, unverified read of the same
	// auth-relevant document Load already checked.
	BrokerPosture BrokerPosture

	// Populated according to the requested Scope.
	SidecarBadge  *badge.Badge
	OperatorBadge *badge.Badge
	Status        *StatusReport

	// brokerRender is the sealed state a broker-configuration renderer is
	// allowed to trust. Unexported: nothing outside this package can
	// construct or mutate it, unlike the exported fields above, which a
	// caller can freely reassign after Load returns — including setting
	// Insecure to true on an otherwise-secured Resolved to suppress
	// auth rendering entirely. BrokerRenderSnapshot hands out a copy,
	// captured once, at the moment Load actually resolved it.
	brokerRender BrokerRenderSnapshot
}

// BrokerRenderSnapshot is the exact state a broker-configuration renderer
// (internal/broker) is allowed to build from: the project directory and,
// under auth: required, the resolved root and verified broker
// posture — captured once by Load and never re-derived from Resolved's own
// exported fields, which are ordinary mutable Go struct fields a caller
// can change at any time after Load returns.
type BrokerRenderSnapshot struct {
	ProjectDir string
	// StateRoot is the sealed local runtime-state directory selected by Load.
	StateRoot     string
	Insecure      bool
	Root          string // resolved, absolute; zero value when Insecure
	SystemAccount string
	// DeploymentAccount is the account that actually owns application
	// JetStream data and issued credentials — distinct from SystemAccount,
	// which is NATS's own operator-mode system account. See
	// BrokerPosture.DeploymentAccount.
	DeploymentAccount  string
	ClientAuthRequired bool
	// ClientURL is qunerve.yaml's broker.client_url, exactly as Load read
	// it. A consumer validating a rendered configuration against the
	// project's declared endpoint (internal/broker.ValidateDevelopmentPosture,
	// for instance) reads it from here rather than Resolved.Deployment,
	// which a caller can reassign after Load returns.
	ClientURL string
	// MaxPayloadBytes is the deployment's configured payload limit. The
	// generated broker configuration sets max_payload from it plus the
	// runtime's envelope allowance, so the broker accepts exactly the
	// messages the runtime will emit and no more.
	MaxPayloadBytes int
}

// BrokerRenderSnapshot returns the sealed snapshot Load captured. It is a
// copy — struct values in Go are copied on return — so mutating the result
// can never reach back into the Resolved it came from, and there is no
// exported way to build one independently of a real Load call.
func (r *Resolved) BrokerRenderSnapshot() BrokerRenderSnapshot {
	return r.brokerRender
}

// Load resolves the project rooted at dir for the given scope, running the
// common mode, binding, trust, and broker-certificate checks before resolving
// only what scope asks for. now is the reference time for every validity check, so callers
// can test around an expiry boundary without waiting for one to arrive.
//
// This is the one resolver: every command reaches artifacts through Load,
// never by constructing a path itself, and Load never resolves lazily once
// asked — the common steps always run in full before scope is consulted.
func Load(dir string, scope Scope, now time.Time) (*Resolved, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("make project directory absolute: %w", err)
	}
	dir = absDir
	stateRoot, err := ResolveStateRoot(dir)
	if err != nil {
		return nil, err
	}
	depCfg, err := loadDeploymentConfig(dir)
	if err != nil {
		return nil, err
	}

	authPath := filepath.Join(dir, "auth.yaml")
	bindingExists, err := fileExists(authPath)
	if err != nil {
		return nil, err
	}

	// Step 1's mode gate. Under auth: none, loading stops here — steps
	// 2–6 never run, and nothing auth-related is touched.
	if depCfg.Auth == AuthNone {
		if bindingExists {
			return nil, fmt.Errorf("%w: %s", ErrAuthBindingUnexpected, authPath)
		}
		return &Resolved{
			ProjectDir: dir, Deployment: depCfg, Insecure: true,
			brokerRender: BrokerRenderSnapshot{
				ProjectDir: dir, StateRoot: stateRoot, Insecure: true,
				ClientURL:       depCfg.Broker.ClientURL,
				MaxPayloadBytes: depCfg.effectiveMaxPayloadBytes(),
			},
		}, nil
	}

	// auth: required from here on.
	if !bindingExists {
		return nil, fmt.Errorf("%w: %s has no auth.yaml — run `qunerve auth config`", ErrAuthBindingMissing, dir)
	}

	var binding Binding
	if err := decodeStrict(authPath, &binding); err != nil {
		return nil, fmt.Errorf("%s: %w", authPath, err)
	}
	if err := binding.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", authPath, err)
	}

	return resolveWithBindingAtStateRoot(dir, stateRoot, depCfg, binding, scope, now)
}

// resolveWithBinding performs Load's common binding and trust checks, taking
// an already-decoded binding rather than reading auth.yaml itself. This
// is the seam `qunerve auth config` uses to check a
// candidate binding without it ever having been written to disk.
func resolveWithBinding(dir string, depCfg DeploymentConfig, binding Binding, scope Scope, now time.Time) (*Resolved, error) {
	stateRoot, err := ResolveStateRoot(dir)
	if err != nil {
		return nil, err
	}
	return resolveWithBindingAtStateRoot(dir, stateRoot, depCfg, binding, scope, now)
}

func resolveWithBindingAtStateRoot(dir, stateRoot string, depCfg DeploymentConfig, binding Binding, scope Scope, now time.Time) (*Resolved, error) {
	// Step 2: resolve root, relative to the project directory — never the
	// caller's working directory.
	root, err := resolveRoot(dir, binding.Root)
	if err != nil {
		return nil, err
	}
	dep := layout.NewBundle(root)

	// Step 3: bundle.yaml — domain identity and the policy snapshot —
	// plus the broker posture cross-checks.
	var snapshot bundleYAMLDocument
	if err := decodeStrict(dep.BundleYAML(), &snapshot); err != nil {
		return nil, fmt.Errorf("%s: %w", dep.BundleYAML(), err)
	}
	if snapshot.Version != schemaVersion {
		return nil, fmt.Errorf("%s: version %d is not supported (expected %d)", dep.BundleYAML(), snapshot.Version, schemaVersion)
	}
	if snapshot.Domain != binding.Domain {
		return nil, fmt.Errorf("%s: domain %q does not match the binding's %q", dep.BundleYAML(), snapshot.Domain, binding.Domain)
	}
	policy := snapshot.TLS.decode()

	posture, err := verifyBrokerPosture(dep, policy.ClientAuthRequired)
	if err != nil {
		return nil, err
	}
	if err := verifyBootstrapKeypairPresence(dep, policy.ClientAuthRequired); err != nil {
		return nil, err
	}

	// Step 4: anchor the badge verifier and both certificate authorities.
	anchors, err := loadAnchors(dep)
	if err != nil {
		return nil, err
	}

	// Step 5: the broker's public certificate — chain, validity, and SAN
	// coverage of the declared client_url host. server-key.pem is never
	// opened on this path, for any scope.
	host, err := clientURLHost(depCfg.Broker.ClientURL)
	if err != nil {
		return nil, err
	}
	if err := verifyServerCertificate(dep, host, now, anchors); err != nil {
		return nil, err
	}

	resolved := &Resolved{
		ProjectDir:    dir,
		Deployment:    depCfg,
		Root:          root,
		Binding:       binding,
		Anchors:       anchors,
		BrokerPosture: posture,
		brokerRender: BrokerRenderSnapshot{
			ProjectDir:         dir,
			StateRoot:          stateRoot,
			Insecure:           false,
			Root:               root,
			SystemAccount:      posture.SystemAccount,
			DeploymentAccount:  posture.DeploymentAccount,
			ClientAuthRequired: posture.ClientAuthRequired,
			ClientURL:          depCfg.Broker.ClientURL,
			MaxPayloadBytes:    depCfg.effectiveMaxPayloadBytes(),
		},
	}

	// Step 6: only what scope asks for.
	switch scope.Kind {
	case KindBroker:
		// Broker scope needs only the common project checks. It does not
		// resolve a badge or open broker private material.
	case KindSidecar:
		b, err := resolveSidecarBadge(dir, dep, scope.Name, policy, anchors, now)
		if err != nil {
			return nil, err
		}
		resolved.SidecarBadge = b
	case KindOperator:
		b, err := resolveOperatorBadge(dep, scope.Name, policy, anchors, now)
		if err != nil {
			return nil, err
		}
		resolved.OperatorBadge = b
	case KindStatus:
		resolved.Status = buildStatusReport(dir, dep, policy, anchors, now)
	default:
		return nil, fmt.Errorf("unknown scope %v", scope.Kind)
	}
	return resolved, nil
}

func loadDeploymentConfig(dir string) (DeploymentConfig, error) {
	path := filepath.Join(dir, "qunerve.yaml")
	var cfg DeploymentConfig
	if err := decodeStrict(path, &cfg); err != nil {
		return DeploymentConfig{}, fmt.Errorf("%s: %w", path, err)
	}
	if err := cfg.validate(); err != nil {
		return DeploymentConfig{}, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func fileExists(path string) (bool, error) {
	_, err := os.Stat(path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	default:
		return false, fmt.Errorf("inspect %s: %w", path, err)
	}
}

// resolveRoot resolves the binding's root relative to the project
// directory — never the caller's working directory — and confirms it is a
// readable directory with no authority/ entry: a binding pointed at a
// domain root instead of its bundle/ subtree would have exactly this,
// and it is caught here rather than after resolving artifacts through it.
// os.Stat already follows a symlinked root to its target, so a mounted
// secret delivered as a symlink needs no special handling.
func resolveRoot(projectDir, root string) (string, error) {
	if root == "" {
		return "", errors.New("auth.yaml: root is required")
	}
	resolved := root
	if !filepath.IsAbs(resolved) {
		resolved = filepath.Join(projectDir, resolved)
	}
	// Made absolute regardless of whether projectDir itself was relative to
	// the caller's working directory. Root's contract guarantees a resolved,
	// absolute path, and every consumer should be able to rely on that
	// without re-deriving it against a working directory of their own.
	resolved, err := filepath.Abs(resolved)
	if err != nil {
		return "", fmt.Errorf("auth.yaml: root %s: %w", root, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("auth.yaml: root %s: %w", root, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("auth.yaml: root %s is not a directory", root)
	}
	authorityExists, err := fileExists(filepath.Join(resolved, "authority"))
	if err != nil {
		return "", err
	}
	if authorityExists {
		return "", fmt.Errorf("auth.yaml: root %s contains an authority/ entry — "+
			"it must point at a domain's bundle/ subtree, not the domain root itself", root)
	}
	return resolved, nil
}

func clientURLHost(clientURL string) (string, error) {
	u, err := url.Parse(clientURL)
	if err != nil {
		return "", fmt.Errorf("broker.client_url is not a valid URL: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("broker.client_url must name a host")
	}
	return host, nil
}
