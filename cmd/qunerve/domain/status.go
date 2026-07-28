package domain

import (
	"errors"
	"fmt"
	"time"

	"github.com/qunerve/qunerve/internal/security/workspace"
)

const statusUsage = "usage: qunerve security status"

// cmdStatus implements `qunerve security status`.
//
// It performs no write of any kind — no recovery, no reissue, no repair —
// which is what makes it safe to run on a domain in any state, including one
// a writing command would refuse to touch. Diagnose, not Open, is what makes
// that possible: a policy mismatch is reported here rather than causing this
// command to fail the way every writing command does.
//
// Nothing printed here is a credential, a private key, a badge payload, or a
// JWT body — only names, kinds, expiry timestamps, and redacted problem
// descriptions.
func cmdStatus(args []string) error {
	if len(args) != 0 {
		return errors.New(statusUsage)
	}
	report, err := workspace.Diagnose(".")
	if err != nil {
		return err
	}
	printReport(report)
	return nil
}

func printReport(r *workspace.Report) {
	fmt.Printf("domain: %s\n\n", r.Name)

	if r.PolicyMismatch {
		fmt.Println("! TLS issuance policy mismatch — security.yaml no longer matches the issued snapshot")
		fmt.Printf("    declared: client_auth_required=%t peering_identities=%t\n",
			r.DeclaredPolicy.ClientAuthRequired, r.DeclaredPolicy.PeeringIdentities)
		fmt.Printf("    issued:   client_auth_required=%t peering_identities=%t\n",
			r.SnapshotPolicy.ClientAuthRequired, r.SnapshotPolicy.PeeringIdentities)
		fmt.Println("    This is not repaired automatically; restore security.yaml or create a new domain.")
		fmt.Println()
	} else {
		fmt.Printf("policy: client_auth_required=%t peering_identities=%t\n\n",
			r.SnapshotPolicy.ClientAuthRequired, r.SnapshotPolicy.PeeringIdentities)
	}

	fmt.Println("broker certificate:")
	switch {
	case r.CertificateProblem != "":
		fmt.Printf("  ! %s\n", r.CertificateProblem)
	default:
		fmt.Printf("  covers: %v\n", r.IssuedSANs)
		if len(r.MissingSANs) > 0 {
			fmt.Printf("  ! declared but not issued: %v — run `qunerve security cert reissue`\n", r.MissingSANs)
		}
		if len(r.ExtraSANs) > 0 {
			fmt.Printf("  ! issued but no longer declared: %v\n", r.ExtraSANs)
		}
	}
	if r.KeypairMismatch {
		fmt.Println("  ! certificate and private key do not match — run `qunerve security cert reissue`")
	}
	fmt.Println()

	if r.KeypairPreviousPresent || r.KeypairStagedPresent {
		fmt.Println("! an interrupted certificate reissue was left behind:")
		if r.KeypairPreviousPresent {
			fmt.Println("    keypair.previous/ is present — the next writing command will recover it")
		}
		if r.KeypairStagedPresent {
			fmt.Println("    keypair.staged/ is present — the next writing command will discard it")
		}
		fmt.Println()
	}

	printBadges("sidecar badges", r.SidecarBadges)
	printBadges("operator badges", r.OperatorBadges)
}

func printBadges(label string, badges []workspace.BadgeStatus) {
	fmt.Printf("%s:\n", label)
	if len(badges) == 0 {
		fmt.Println("  (none)")
		fmt.Println()
		return
	}
	for _, b := range badges {
		switch {
		case b.Problem != "":
			fmt.Printf("  ! %s — %s\n", b.Name, b.Problem)
		default:
			expiry := b.NotAfter.UTC().Format(time.RFC3339)
			if b.Expired {
				fmt.Printf("  ! %s — expired %s\n", b.Name, expiry)
			} else {
				fmt.Printf("  %s — valid until %s\n", b.Name, expiry)
			}
		}
	}
	fmt.Println()
}
