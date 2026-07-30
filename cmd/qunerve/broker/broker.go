// Package broker implements the `qunerve broker` command family:
// `config show`, `config validate`, `start`, `status`, `logs`,
// `restart`, `stop`, plus the hidden internal child dispatch `start`
// uses to re-exec itself as the broker child (internal/broker.RunChild).
// Every handler resolves the project through
// internal/project.Load(..., BrokerScope(), now) — never by
// hand-assembling a path — and never generates security identities of its
// own; identity resolution belongs to internal/project and
// internal/auth/layout alone.
package broker

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	ibroker "github.com/qunerve/qunerve/internal/broker"
	"github.com/qunerve/qunerve/internal/broker/lifecycle"
)

var execPath = os.Executable
var testLifecycleServiceFactory func() *lifecycle.Service

func newLifecycleService() *lifecycle.Service {
	if testLifecycleServiceFactory != nil {
		return testLifecycleServiceFactory()
	}
	return lifecycle.NewService(
		ibroker.EnvAdapter{},
		ibroker.SupervisorAdapter{
			ExecPath: execPath,
		},
		ibroker.ControlAdapter{},
		ibroker.ProvisionerAdapter{},
		lifecycle.DefaultPolicy(),
	)
}

// Usage is the one-line summary main prints for `qunerve broker`.
const Usage = "usage: qunerve broker <config|start|status|logs|restart|stop> [flags]"

// Run dispatches a `qunerve broker ...` invocation.
func Run(args []string) error {
	if len(args) == 0 {
		return errors.New(Usage)
	}
	switch args[0] {
	case "config":
		return cmdConfig(args[1:])
	case "start":
		return cmdStart(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "logs":
		return cmdLogs(args[1:])
	case "restart":
		return cmdRestart(args[1:])
	case "stop":
		return cmdStop(args[1:])
	default:
		return fmt.Errorf("unknown broker subcommand %q (expected config, start, status, logs, restart, or stop)\nRun 'qunerve help broker' for usage.", args[0])
	}
}

// discoverProjectDir finds the project this invocation runs inside: the
// current working directory, required to contain qunerve.yaml. Mirrors
// cmd/qunerve/project's own discoverProjectDir — duplicated rather than
// imported, since that helper is unexported and this package's commands
// need the identical "run from inside the project" discovery rule
// sidecar/ctl commands already use.
func discoverProjectDir() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("determine working directory: %w", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "qunerve.yaml")); err != nil {
		return "", fmt.Errorf("%s: no qunerve.yaml found; broker commands run inside a project", dir)
	}
	return dir, nil
}

// brokerInstanceID is the cliprocess id this project's single managed
// broker (one broker process per project) registers under. cliprocess's
// own run directory (~/.qunerve/run) is
// shared across every project on the host — not scoped per project — so
// a fixed literal like "broker" would collide the moment two different
// projects' brokers were started on the same machine. Deriving the id
// from the project's own absolute path (SHA-256, truncated — cliprocess
// ids are capped at 128 characters and must match idPattern) keeps two
// unrelated projects' brokers apart without either one needing to name
// itself.
func brokerInstanceID(projectDir string) string {
	h := sha256.Sum256([]byte(projectDir))
	return "broker-" + hex.EncodeToString(h[:])[:16]
}
