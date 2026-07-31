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

func brokerInstanceID(projectDir string) string {
	h := sha256.Sum256([]byte(projectDir))
	return "broker-" + hex.EncodeToString(h[:])[:16]
}
