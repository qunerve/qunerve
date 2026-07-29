package broker

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	ibroker "github.com/qunerve/qunerve/internal/broker"
	iproject "github.com/qunerve/qunerve/internal/project"
)

// ConfigUsage is the one-line summary for `qunerve broker config`.
const ConfigUsage = "usage: qunerve broker config <show|validate>"

func cmdConfig(args []string) error {
	if len(args) == 0 {
		return errors.New(ConfigUsage)
	}
	switch args[0] {
	case "show":
		return cmdConfigShow(args[1:])
	case "validate":
		return cmdConfigValidate(args[1:])
	default:
		return fmt.Errorf("unknown broker config subcommand %q (expected show or validate)\nRun 'qunerve help broker config' for usage.", args[0])
	}
}

// cmdConfigShow prints the exact bytes that belong at
// .qunerve/run/broker-effective.conf — the tracked broker.conf's own
// include plus, under security: required, the rendered tls/operator/
// system_account/resolver stanzas — without writing them to disk. It is
// always secret-free: internal/broker.RenderEffectiveConfig never embeds
// key material, only paths to it.
func cmdConfigShow(args []string) error {
	fs := flag.NewFlagSet("broker config show", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve broker config show", fs.Arg(0))
	}

	projectDir, err := discoverProjectDir()
	if err != nil {
		return err
	}
	resolved, err := iproject.Load(projectDir, iproject.BrokerScope(), time.Now())
	if err != nil {
		return err
	}
	body, err := ibroker.RenderEffectiveConfig(resolved)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(body)
	return err
}

// cmdConfigValidate resolves and renders the tracked and effective broker
// configuration and checks it against the development-posture rules
// ValidateDevelopmentPosture enforces — the same checks `broker start`
// itself runs before ever spawning a child — without starting anything.
func cmdConfigValidate(args []string) error {
	fs := flag.NewFlagSet("broker config validate", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\nusage: qunerve broker config validate", fs.Arg(0))
	}

	projectDir, err := discoverProjectDir()
	if err != nil {
		return err
	}
	resolved, err := iproject.Load(projectDir, iproject.BrokerScope(), time.Now())
	if err != nil {
		return err
	}
	if err := ibroker.WriteEffectiveConfig(resolved); err != nil {
		return err
	}
	if err := ibroker.ValidateDevelopmentPosture(resolved); err != nil {
		return err
	}
	fmt.Println("broker config: OK")
	return nil
}
