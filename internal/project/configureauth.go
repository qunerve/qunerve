package project

import (
	"fmt"
	"net/url"
	"path/filepath"
	"time"

	"github.com/qunerve/qunerve/internal/auth/layout"
)

// ConfigureAuthOptions configures ConfigureAuth.
type ConfigureAuthOptions struct {
	// ProjectDir is the immediate current project ConfigureAuth reconfigures.
	ProjectDir string
	// AuthArg is the raw auth argument: an auth-domain root or a delivered
	// deployment root.
	AuthArg string
	// InvocationDir is the directory AuthArg is resolved against — the
	// caller's working directory, which is ProjectDir for every real
	// invocation but kept separate here so tests need not change the
	// process's actual working directory to exercise relative arguments.
	InvocationDir string
}

// ConfigureAuth implements `qunerve auth new`'s composition step and
// `qunerve auth config`: it points ProjectDir at delivered auth, creating no
// local auth/ of its own.
//
// ConfigureAuth accepts a project already declaring auth: required — it
// validates the candidate configuration first and, on success, replaces
// auth.yaml. This allows it to re-point an already-configured project at
// different delivered auth. It accepts an auth: none project too, in which
// case it also flips qunerve.yaml's auth field to required and its broker URL
// scheme from nats:// to tls://, preserving host and port — the one-time
// transition a fresh local auth/ or a first `qunerve auth config` performs.
//
// Nothing is written until the complete new state — the candidate
// qunerve.yaml together with the candidate binding — verifies exactly as
// Load would resolve it, including that the delivered broker certificate
// covers the configured host: a failure during that validation, or any
// error before it, leaves every existing file byte-identical.
//
// Once validation passes, the two writes below (qunerve.yaml, when its
// broker scheme is changing, then auth.yaml) are not published as one
// atomic unit — this package holds no lock, and neither write depends on
// staging the whole project directory. A failure between them leaves
// qunerve.yaml already declaring auth: required with no matching
// auth.yaml yet; Load reports this plainly (ErrAuthBindingMissing,
// pointing at `qunerve auth config`) rather than resolving something
// wrong, and rerunning ConfigureAuth with the same argument completes the
// remaining write, since the first is now a no-op.
func ConfigureAuth(opts ConfigureAuthOptions) error {
	absProjectDir, err := filepath.Abs(opts.ProjectDir)
	if err != nil {
		return fmt.Errorf("make project directory absolute: %w", err)
	}
	opts.ProjectDir = absProjectDir

	cfg, err := loadDeploymentConfig(opts.ProjectDir)
	if err != nil {
		return err
	}

	root, argWasAbsolute, err := ResolveAuthArg(opts.InvocationDir, opts.AuthArg)
	if err != nil {
		return err
	}
	rootValue, err := RebaseRoot(opts.ProjectDir, root, argWasAbsolute)
	if err != nil {
		return err
	}
	var snapshot bundleYAMLDocument
	if err := decodeStrict(filepath.Join(root, "bundle.yaml"), &snapshot); err != nil {
		return err
	}
	binding := Binding{Version: schemaVersion, Domain: snapshot.Domain, Root: rootValue}

	newCfg := cfg
	newCfg.Auth = AuthRequired
	if cfg.Auth == AuthNone {
		newClientURL, err := schemeToTLS(cfg.Broker.ClientURL)
		if err != nil {
			return err
		}
		newCfg.Broker.ClientURL = newClientURL
	}

	// Validate the complete candidate state in memory, against the real
	// project directory, before writing anything — the same cross-signed
	// checks Load performs, including that the delivered certificate
	// covers the configured host.
	if _, err := resolveWithBinding(opts.ProjectDir, newCfg, binding, BrokerScope(), time.Now()); err != nil {
		return fmt.Errorf("%s does not verify with this auth configuration, so nothing was written: %w",
			opts.ProjectDir, err)
	}

	if newCfg.Broker.ClientURL != cfg.Broker.ClientURL {
		qunerveYAML := filepath.Join(opts.ProjectDir, "qunerve.yaml")
		body, err := marshalDocument("qunerve.yaml", &newCfg)
		if err != nil {
			return err
		}
		if err := writeTempThenRename(qunerveYAML, body, layout.PublicFileMode); err != nil {
			return err
		}
	}

	authYAML := filepath.Join(opts.ProjectDir, "auth.yaml")
	authBody, err := marshalBinding(binding.Domain, binding.Root)
	if err != nil {
		return err
	}
	if err := writeTempThenRename(authYAML, authBody, layout.PublicFileMode); err != nil {
		return err
	}
	return syncDir(opts.ProjectDir)
}

// schemeToTLS changes clientURL's scheme to tls://, preserving host, port,
// and every other component untouched.
func schemeToTLS(clientURL string) (string, error) {
	u, err := url.Parse(clientURL)
	if err != nil {
		return "", fmt.Errorf("broker.client_url is not a valid URL: %w", err)
	}
	u.Scheme = "tls"
	return u.String(), nil
}
