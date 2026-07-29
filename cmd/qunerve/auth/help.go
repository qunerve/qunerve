package auth

import (
	"fmt"
	"io"
)

const securityHelpText = `Create and manage local auth.

Usage:
  qunerve auth new [name]
	qunerve auth init
  qunerve auth config <path>
  qunerve auth badge <new|reissue> ...
  qunerve auth cert reissue
  qunerve auth status

Run 'qunerve help auth <command>' for command-specific help.
`

const securityNewHelpText = `Ensure the named Qunerve directory has local auth/.

Usage:
  qunerve auth new [name]

The optional name is the Qunerve child directory name and defaults to
"qunerve" — the same directory qunerve new composes with. The domain name
is always "<project-name>-auth", derived from the application directory.
Exposes no issuance-policy or certificate options: non-default values
belong in auth/config.yaml, written before this command runs.

Example:
  qunerve auth new
  qunerve auth new infrastructure
`

const securityInitHelpText = `Initialize local auth in the current Qunerve directory.

Usage:
  qunerve auth init

Takes no arguments or flags. Derives the domain name from the current
directory's parent application directory. Creates auth/ but never creates
project/; a later qunerve init composes with the generated local auth.

Example:
  cd amazon/qunerve
  qunerve auth init
`

const securityConfigHelpText = `Configure the current project to use externally delivered auth.

Usage:
  qunerve auth config <path>

Must run from inside the Qunerve project it configures. path is either an
auth-domain root or a delivered deployment/ tree. Creates no local auth/
and never opens authority/.

Example:
  qunerve auth config /mnt/example-auth/deployment
`

const securityBadgeHelpText = `Create and manage sidecar and operator badges.

Usage:
  qunerve auth badge new <sidecar|operator> <name> [<name>...]
  qunerve auth badge reissue <sidecar|operator> <name>

Must run from inside an auth domain directory.

Run 'qunerve help auth badge <command>' for command-specific help.
`

const securityBadgeNewHelpText = `Issue one or more badges.

Usage:
  qunerve auth badge new <sidecar|operator> <name> [<name>...]

Must run from inside an auth domain directory. Names are processed
independently: one that already has a badge does not stop the rest from
being created.

Example:
  qunerve auth badge new sidecar payment
`

const securityBadgeReissueHelpText = `Reissue one badge.

Usage:
  qunerve auth badge reissue <sidecar|operator> <name>

Must run from inside an auth domain directory. This replaces the
credential; it does not revoke the one it replaces — the previous badge
remains valid until it expires on its own.
`

const securityCertHelpText = `Manage the domain's broker certificate.

Usage:
  qunerve auth cert reissue

Run 'qunerve help auth cert <command>' for command-specific help.
`

const securityCertReissueHelpText = `Reissue the broker certificate.

Usage:
  qunerve auth cert reissue

Must run from inside an auth domain directory. The CA is not rotated
and no badge is invalidated; a running broker keeps serving the old
certificate until it restarts.
`

const securityStatusHelpText = `Inspect an auth domain's certificate and badge state.

Usage:
  qunerve auth status

Must run from inside an auth domain directory. Performs no write of
any kind — safe to run against a domain in any state.
`

// Help writes security's own scoped help for path — the command words
// following "security" — to w. path may be the syntax-oriented form
// following `qunerve help auth ...` or the remaining real invocation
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
	case "init":
		fmt.Fprint(w, securityInitHelpText)
	case "config":
		fmt.Fprint(w, securityConfigHelpText)
	case "badge":
		return badgeHelp(w, path[1:])
	case "cert":
		return certHelp(w, path[1:])
	case "status":
		fmt.Fprint(w, securityStatusHelpText)
	default:
		return fmt.Errorf("unknown auth subcommand %q (expected new, init, config, badge, cert, or status)\nRun 'qunerve help auth' for usage.", path[0])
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
		return fmt.Errorf("unknown auth badge subcommand %q (expected new or reissue)\nRun 'qunerve help auth badge' for usage.", path[0])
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
		return fmt.Errorf("unknown auth cert subcommand %q (expected reissue)\nRun 'qunerve help auth cert' for usage.", path[0])
	}
	return nil
}
