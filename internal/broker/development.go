package broker

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/nats-io/nats-server/v2/server"

	"github.com/qunerve/qunerve/internal/project"
)

// loopbackHosts is the set of hostnames ValidateDevelopmentPosture treats
// as "loopback" — the same set
// a freshly generated project's own client_url and broker.conf agree on.
// "0.0.0.0" is deliberately excluded: it binds every interface, which is
// not what "loopback only" means even though it accepts loopback
// connections too. Keys are lowercase; isLoopback normalizes before
// looking up, since a DNS name (unlike an IP literal) is case-insensitive
// — "LOCALHOST" names the same host as "localhost".
var loopbackHosts = map[string]bool{
	"127.0.0.1": true,
	"::1":       true,
	"localhost": true,
}

func isLoopback(host string) bool {
	return loopbackHosts[strings.ToLower(host)]
}

// ValidateDevelopmentPosture checks resolved's already-published effective
// broker configuration against a development project's own posture rules:
// JetStream is enabled, the listener port agrees
// with qunerve.yaml's declared broker.client_url, the JetStream storage
// path resolves inside the project's own .qunerve/broker/ directory, and
// the listener is loopback unless the project's own endpoint was changed
// from the loopback default.
//
// It parses the effective file with the real NATS server configuration
// parser — the same one broker start and broker config validate parse it
// with — rather than reading the tracked broker.conf's own values, so a
// key composed in from the rendered security fragment can never disagree
// with what this check examines.
func ValidateDevelopmentPosture(resolved *project.Resolved) error {
	snap := resolved.BrokerRenderSnapshot()
	ws := NewWorkspaceAt(snap.ProjectDir, snap.StateRoot)
	effectivePath := ws.EffectiveConfigPath()

	opts, err := server.ProcessConfigFile(effectivePath)
	if err != nil {
		return fmt.Errorf("%s: %w", effectivePath, err)
	}

	if !opts.JetStream {
		return fmt.Errorf("%s: jetstream is not enabled — broker/broker.conf must declare a jetstream {} block", effectivePath)
	}

	// Read from the sealed snapshot, not resolved.Deployment.Broker.ClientURL:
	// Resolved's exported fields are ordinary mutable Go struct fields a
	// caller can reassign after Load returns, and this function must
	// validate against exactly what Load actually resolved, the same
	// reason RenderEffectiveConfig never reads Resolved's exported fields
	// either. The sealed snapshot preserves the values Load verified.
	wantHost, wantPort, err := clientURLHostPort(snap.ClientURL)
	if err != nil {
		return err
	}
	if opts.Port != wantPort {
		return fmt.Errorf("%s: listener port %d does not match qunerve.yaml's broker.client_url port %d",
			effectivePath, opts.Port, wantPort)
	}

	// The listener must stay loopback only as long as the project's own
	// endpoint still is. A project whose client_url was deliberately
	// pointed elsewhere (a container's own DNS name, for instance) is not
	// held to a loopback listener — that check exists to catch a
	// loopback-only project whose broker.conf was edited to listen
	// somewhere else without qunerve.yaml agreeing, not to forbid a
	// non-loopback deployment outright.
	if isLoopback(wantHost) && !isLoopback(opts.Host) {
		return fmt.Errorf("%s: listener host %q is not loopback, but qunerve.yaml's broker.client_url (host %q) still is",
			effectivePath, opts.Host, wantHost)
	}

	// StoreDir is never resolved by the NATS parser itself — the broker
	// runs with the project root as its working directory specifically
	// so a relative store_dir resolves from there, not from
	// wherever this validation happens to run. Resolving it the same way
	// here, rather than trusting the raw string, is what lets this check
	// catch a store_dir that only looks contained until it is actually
	// resolved (e.g. "../../.qunerve/broker/jetstream").
	storeDir := opts.StoreDir
	if !filepath.IsAbs(storeDir) {
		storeDir = filepath.Join(snap.ProjectDir, storeDir)
	}
	brokerDir := ws.BrokerDir()

	// A purely lexical containment check trusts the path's spelling, not
	// where it actually leads: a symlink at or beneath .qunerve/broker/
	// can point storeDir's real target outside it while its literal
	// string still reads as contained. Resolving symlinks along whatever
	// prefix of each path already exists — and treating the rest
	// literally, since JetStream's own directories are typically created
	// by the broker on first start, not by this validation — closes that
	// gap without requiring either path to exist yet.
	realStoreDir, err := resolveExistingSymlinks(filepath.Clean(storeDir))
	if err != nil {
		return fmt.Errorf("%s: resolve jetstream store_dir %q: %w", effectivePath, opts.StoreDir, err)
	}
	realBrokerDir, err := resolveExistingSymlinks(filepath.Clean(brokerDir))
	if err != nil {
		return fmt.Errorf("%s: resolve %s: %w", effectivePath, brokerDir, err)
	}

	rel, err := filepath.Rel(realBrokerDir, realStoreDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s: jetstream store_dir %q does not resolve inside %s",
			effectivePath, opts.StoreDir, brokerDir)
	}

	return nil
}

// resolveExistingSymlinks canonicalizes path the way filepath.EvalSymlinks
// does, but tolerates path not existing yet: it resolves the longest
// existing ancestor's real location and rejoins the remaining, not-yet-
// created components literally. path must already be absolute and clean.
func resolveExistingSymlinks(path string) (string, error) {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		return real, nil
	}
	parent := filepath.Dir(path)
	if parent == path {
		// Reached the filesystem root without finding an existing
		// ancestor to resolve against; nothing left to canonicalize.
		return path, nil
	}
	realParent, err := resolveExistingSymlinks(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(realParent, filepath.Base(path)), nil
}

// clientURLHostPort parses qunerve.yaml's broker.client_url into the host
// and port a listener must match. A URL with no explicit port defaults to
// NATS's own well-known client port, matching how a NATS client resolves
// the same URL.
func clientURLHostPort(clientURL string) (host string, port int, err error) {
	u, err := url.Parse(clientURL)
	if err != nil {
		return "", 0, fmt.Errorf("broker.client_url is not a valid URL: %w", err)
	}
	host = u.Hostname()
	if host == "" {
		return "", 0, errors.New("broker.client_url must name a host")
	}
	if p := u.Port(); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil {
			return "", 0, fmt.Errorf("broker.client_url has an invalid port: %w", err)
		}
		return host, port, nil
	}
	return host, server.DEFAULT_PORT, nil
}
