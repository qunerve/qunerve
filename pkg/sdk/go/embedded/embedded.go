package embedded

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/qunerve/qunerve/internal/compose"
	"github.com/qunerve/qunerve/internal/config"
	"github.com/qunerve/qunerve/internal/project"
	"github.com/qunerve/qunerve/internal/tracing"
	qunerve "github.com/qunerve/qunerve/pkg/sdk/go"
)

// Options carries the optional construction parameters; the zero value is
// not valid, because Security is not — the zero SecuritySource is
// deliberately unusable (see Insecure and FromBadge). Every other field
// keeps its own zero-value default. The other required parameter — the
// broker URL — is positional on NewClient.
type Options struct {
	// Info describes this application to the runtime and the mesh.
	// Optional; Info.InstanceID is generated when empty and
	// stamped on telemetry as service.instance.id.
	Info qunerve.Info
	// NodeID identifies this runtime instance, like node.id in the daemon's
	// configuration file. Empty defaults to the verified badge's own name
	// when Security is FromBadge — the only name it could ever match — or
	// to "embedded-" plus a prefix of Info.InstanceID when Security is
	// Insecure. Set explicitly with FromBadge and it must equal the
	// badge's signed name; a mismatch is refused at construction.
	NodeID string

	Broker  BrokerOptions
	Tracing TracingOptions
	// Security selects how NewClient authenticates to the broker. Required:
	// embedded.Insecure() or embedded.FromBadge(...).
	Security SecuritySource
}

// BrokerOptions mirrors the daemon's broker configuration block, minus the
// URL, which is NewClient's positional argument.
type BrokerOptions struct {
	// Type selects the broker driver. Empty defaults to "nats", the only
	// driver supported today.
	Type string
	// ConnectTimeout bounds the initial connection — NewClient does not
	// return until the broker is reachable. Empty defaults to 5s.
	ConnectTimeout time.Duration
}

// TracingOptions mirrors the daemon's tracing configuration block.
type TracingOptions struct {
	Enabled      bool
	OTLPEndpoint string
}

const (
	defaultBrokerType     = "nats"
	defaultConnectTimeout = 5 * time.Second
)

// NewClient assembles the runtime in-process and returns the mode-agnostic
// Client. It blocks until the broker connection is established (bounded by
// Broker.ConnectTimeout) and fails rather than return a client whose first
// calls would fail — including an invalid Security.FromBadge badge, which
// fails here rather than at first connect. Close releases the broker
// connection and flushes spans; signal handling stays with the host
// application.
func NewClient(brokerURL string, opts Options) (qunerve.Client, error) {
	if opts.Info.InstanceID == "" {
		opts.Info.InstanceID = qunerve.NewID()
	}
	rc, err := opts.resolve(brokerURL)
	if err != nil {
		return nil, err
	}
	return newClient(rc, identity(rc.NodeID, opts.Info))
}

// NewClientFromConfigFile assembles the runtime from the same YAML file the
// daemon consumes, so one configuration drives either mode.
// node.ipc_socket_path is ignored — embedded mode binds nothing.
func NewClientFromConfigFile(path string) (qunerve.Client, error) {
	cfg, err := config.Load(path)
	if err != nil {
		return nil, fmt.Errorf("qunerve: embedded config: %w", err)
	}
	rc, err := cfg.Resolve()
	if err != nil {
		return nil, fmt.Errorf("qunerve: embedded config: %w", err)
	}
	return newClient(rc, identity(cfg.Node.ID, qunerve.Info{}))
}

func newClient(rc *project.RuntimeConfig, id tracing.Identity) (qunerve.Client, error) {
	rt, err := compose.NewRuntime(context.Background(), rc, id)
	if err != nil {
		return nil, fmt.Errorf("qunerve: embedded runtime: %w", err)
	}
	return &client{rt: rt, callerService: id.Service}, nil
}

// identity completes the app-declared Info (generating the instance ID when
// absent) and maps it onto the telemetry identity.
func identity(nodeID string, info qunerve.Info) tracing.Identity {
	if info.InstanceID == "" {
		info.InstanceID = qunerve.NewID()
	}
	return tracing.Identity{
		NodeID:     nodeID,
		Service:    info.Name,
		Version:    info.Version,
		InstanceID: info.InstanceID,
		Labels:     info.Labels,
	}
}

// resolve translates the positional broker URL and Options into the
// resolved configuration compose.NewRuntime consumes, enforcing the same
// rules minus the IPC socket path, which has no embedded equivalent, plus
// the rule that the selected security source fixes the URL scheme, so the
// two can never disagree.
func (o Options) resolve(brokerURL string) (*project.RuntimeConfig, error) {
	brokerType := o.Broker.Type
	if brokerType == "" {
		brokerType = defaultBrokerType
	}
	timeout := o.Broker.ConnectTimeout
	if timeout <= 0 {
		timeout = defaultConnectTimeout
	}

	var errs []error
	if brokerURL == "" {
		errs = append(errs, errors.New("broker URL is required"))
	} else if u, err := url.Parse(brokerURL); err != nil {
		errs = append(errs, fmt.Errorf("broker URL is not a valid URL: %w", err))
	} else if want := o.Security.requiredScheme(); u.Scheme != want {
		errs = append(errs, fmt.Errorf("broker URL must use %s:// with this Security source (got %q)", want, u.Scheme))
	}
	if brokerType != defaultBrokerType {
		errs = append(errs, fmt.Errorf("broker type %q is not supported (only %q)", brokerType, defaultBrokerType))
	}
	if o.Tracing.Enabled && o.Tracing.OTLPEndpoint == "" {
		errs = append(errs, errors.New("Tracing.OTLPEndpoint is required when tracing is enabled"))
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("qunerve: embedded options: %w", err)
	}

	rc := &project.RuntimeConfig{
		BrokerType:          brokerType,
		BrokerURL:           brokerURL,
		ConnectionTimeoutMs: int(timeout.Milliseconds()),
		Tracing: project.TracingDeclaration{
			Enabled:      o.Tracing.Enabled,
			OTLPEndpoint: o.Tracing.OTLPEndpoint,
		},
	}
	// NodeID resolution is the security source's job, not a generic default
	// applied beforehand: a badge source defaults an unset NodeID to the
	// badge's own verified name (the only name it could ever match), while
	// Insecure defaults to an instance-derived one, since there is no
	// badge to name it from.
	if err := o.Security.resolve(rc, o.NodeID, o.Info.InstanceID, time.Now()); err != nil {
		return nil, err
	}
	return rc, nil
}
