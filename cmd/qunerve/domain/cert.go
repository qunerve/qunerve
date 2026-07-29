package domain

import (
	"errors"
	"fmt"

	"github.com/qunerve/qunerve/internal/security/workspace"
)

const certUsage = "usage: qunerve security cert <reissue>"

func runCert(args []string) error {
	if len(args) == 0 {
		return errors.New(certUsage)
	}
	switch args[0] {
	case "reissue":
		return cmdCertReissue(args[1:])
	default:
		return fmt.Errorf("unknown security cert subcommand %q (expected reissue)\nRun 'qunerve help security cert' for usage.", args[0])
	}
}

// cmdCertReissue implements `qunerve security cert reissue`.
//
// It reads certificate_sans from security.yaml and replaces only
// broker/keypair/. The CA is not rotated, no badge is invalidated, and the
// bootstrap credential needs no reconfiguration.
//
// This opens the domain with workspace.Open, not OpenForWriting. Open's
// conservative keypair recovery has no independently-verified replacement to
// fall back on when neither keypair/ nor keypair.previous/ is valid, so it
// would refuse and name this very command as the fix — a dead end.
// ReissueCertificate performs its own repair-capable recovery internally,
// because it is the one command that is about to write and verify a brand
// new pair regardless of what it finds.
func cmdCertReissue(args []string) error {
	if len(args) != 0 {
		return errors.New(certUsage)
	}
	dom, err := workspace.Open(".")
	if err != nil {
		return err
	}
	if err := workspace.ReissueCertificate(dom); err != nil {
		return err
	}
	fmt.Println("reissued the broker certificate")
	fmt.Printf("  covers: %v\n", dom.CertificateSANs)
	fmt.Println()
	fmt.Println("A running broker keeps serving the old certificate until it restarts.")
	return nil
}
