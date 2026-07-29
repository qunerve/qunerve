package domain

import (
	"fmt"
	"io"
)

const securityHelpText = `Create and manage a security domain.

Usage:
  qunerve security new <domain> [flags]
  qunerve security badge <new|reissue> ...
  qunerve security cert reissue
  qunerve security status

Run 'qunerve help security <command>' for command-specific help.
`

const securityNewHelpText = `Create a new security domain.

Usage:
  qunerve security new <domain> [--output <path>] [--client-auth-required] [--no-peering-identities] [--san <name>]...

Options:
  --output <path>            where to create the domain (default ./<domain>)
  --client-auth-required     issue broker client certificates and require them; fixed for the life of the domain
  --no-peering-identities    do not issue peering certificates; fixed for the life of the domain
  --san <name>                an additional hostname or IP the broker certificate vouches for, beyond localhost/127.0.0.1 (repeatable)

Example:
  qunerve security new example-security --client-auth-required
`

const securityBadgeHelpText = `Create and manage sidecar and operator badges.

Usage:
  qunerve security badge new <sidecar|operator> <name> [<name>...]
  qunerve security badge reissue <sidecar|operator> <name>

Must run from inside a security domain directory.

Run 'qunerve help security badge <command>' for command-specific help.
`

const securityBadgeNewHelpText = `Issue one or more badges.

Usage:
  qunerve security badge new <sidecar|operator> <name> [<name>...]

Must run from inside a security domain directory. Names are processed
independently: one that already has a badge does not stop the rest from
being created.

Example:
  qunerve security badge new sidecar payment
`

const securityBadgeReissueHelpText = `Reissue one badge.

Usage:
  qunerve security badge reissue <sidecar|operator> <name>

Must run from inside a security domain directory. This replaces the
credential; it does not revoke the one it replaces — the previous badge
remains valid until it expires on its own.
`

const securityCertHelpText = `Manage the domain's broker certificate.

Usage:
  qunerve security cert reissue

Run 'qunerve help security cert <command>' for command-specific help.
`

const securityCertReissueHelpText = `Reissue the broker certificate.

Usage:
  qunerve security cert reissue

Must run from inside a security domain directory. The CA is not rotated
and no badge is invalidated; a running broker keeps serving the old
certificate until it restarts.
`

const securityStatusHelpText = `Inspect a security domain's certificate and badge state.

Usage:
  qunerve security status

Must run from inside a security domain directory. Performs no write of
any kind — safe to run against a domain in any state.
`

// Help writes security's own scoped help for path — the command words
// following "security" — to w. path may be the syntax-oriented form
// following `qunerve help security ...` or the remaining real invocation
// after the root strips a -h/--help token; leaf arguments after the
// dispatch level has been identified (a domain name, a badge kind and
// names) are ignored either way. An unrecognized command word returns an
// error naming security's own nearest valid parent — itself, since
// nothing owns a level above it — for the caller to surface.
func Help(w io.Writer, path []string) error {
	if len(path) == 0 {
		fmt.Fprint(w, securityHelpText)
		return nil
	}
	switch path[0] {
	case "new":
		fmt.Fprint(w, securityNewHelpText)
	case "badge":
		return badgeHelp(w, path[1:])
	case "cert":
		return certHelp(w, path[1:])
	case "status":
		fmt.Fprint(w, securityStatusHelpText)
	default:
		return fmt.Errorf("unknown security subcommand %q (expected new, badge, cert, or status)\nRun 'qunerve help security' for usage.", path[0])
	}
	return nil
}

func badgeHelp(w io.Writer, path []string) error {
	if len(path) == 0 {
		fmt.Fprint(w, securityBadgeHelpText)
		return nil
	}
	switch path[0] {
	case "new":
		fmt.Fprint(w, securityBadgeNewHelpText)
	case "reissue":
		fmt.Fprint(w, securityBadgeReissueHelpText)
	default:
		return fmt.Errorf("unknown security badge subcommand %q (expected new or reissue)\nRun 'qunerve help security badge' for usage.", path[0])
	}
	return nil
}

func certHelp(w io.Writer, path []string) error {
	if len(path) == 0 {
		fmt.Fprint(w, securityCertHelpText)
		return nil
	}
	switch path[0] {
	case "reissue":
		fmt.Fprint(w, securityCertReissueHelpText)
	default:
		return fmt.Errorf("unknown security cert subcommand %q (expected reissue)\nRun 'qunerve help security cert' for usage.", path[0])
	}
	return nil
}
