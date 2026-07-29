package domain

import (
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/qunerve/qunerve/internal/security/workspace"
)

// Usage is the one-line summary main prints for `qunerve security`.
const Usage = "usage: qunerve security <new|badge|cert|status> [flags]"

const newUsage = "usage: qunerve security new <domain> [--output <path>] [--client-auth-required] [--no-peering-identities] [--san <name>]..."

// Run dispatches a `qunerve security ...` invocation.
func Run(args []string) error {
	if len(args) == 0 {
		return errors.New(Usage)
	}
	switch args[0] {
	case "new":
		return cmdNew(args[1:])
	case "badge":
		return runBadge(args[1:])
	case "cert":
		return runCert(args[1:])
	case "status":
		return cmdStatus(args[1:])
	default:
		return fmt.Errorf("unknown security subcommand %q (expected new, badge, cert, or status)\nRun 'qunerve help security' for usage.", args[0])
	}
}

// cmdNew implements `qunerve security new <domain>`.
//
// It takes a name, an output path, and the two flags that set the immutable
// TLS issuance policy. It reads no project and accepts no deployment input:
// nothing it creates depends on a deployment existing.
func cmdNew(args []string) error {
	// The domain name comes first, then flags. flag.FlagSet stops parsing at
	// the first non-flag token, so accepting them in either order would
	// silently ignore every flag written after the name — a policy flag that
	// is quietly dropped would produce a domain with the wrong immutable
	// settings and no indication of it.
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New(newUsage)
	}
	name := args[0]

	fs := flag.NewFlagSet("security new", flag.ContinueOnError)
	output := fs.String("output", "", "where to create the domain (default ./<domain>)")
	clientAuth := fs.Bool("client-auth-required", false,
		"issue broker client certificates and require them; fixed for the life of the domain")
	noPeering := fs.Bool("no-peering-identities", false,
		"do not issue peering certificates; fixed for the life of the domain")
	var extraSANs stringSliceFlag
	fs.Var(&extraSANs, "san",
		"an additional hostname or IP the broker certificate vouches for, beyond localhost/127.0.0.1 (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q\n%s", fs.Arg(0), newUsage)
	}

	root := *output
	if root == "" {
		root = name
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("resolve output path %s: %w", root, err)
	}

	policy := workspace.DefaultPolicy()
	policy.ClientAuthRequired = *clientAuth
	policy.PeeringIdentities = !*noPeering

	sans := append(append([]string{}, workspace.DefaultCertificateSANs()...), extraSANs...)

	if err := workspace.Create(workspace.CreateOptions{
		Name:            name,
		Root:            absRoot,
		Policy:          policy,
		CertificateSANs: sans,
	}); err != nil {
		return err
	}

	fmt.Printf("created security domain %q at %s\n", name, root)
	fmt.Printf("  client certificates: %s\n", enabledWord(policy.ClientAuthRequired))
	fmt.Printf("  peering identities:  %s\n", enabledWord(policy.PeeringIdentities))
	fmt.Println()
	fmt.Println("These two settings are fixed for the life of this domain. Changing them")
	fmt.Println("means creating a new one.")
	fmt.Println()
	fmt.Printf("Next: issue identities from inside the domain.\n")
	fmt.Printf("  cd %s\n", root)
	fmt.Printf("  qunerve security badge new sidecar <name>\n")
	return nil
}

// stringSliceFlag implements flag.Value, collecting one value per
// occurrence of a repeatable flag (flag.FlagSet has no built-in for this —
// a plain *string only ever keeps the last occurrence).
type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }

func (s *stringSliceFlag) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func enabledWord(on bool) string {
	if on {
		return "enabled"
	}
	return "disabled"
}
