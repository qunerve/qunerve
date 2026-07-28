package workspace

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/qunerve/qunerve/internal/security/badge"
	"github.com/qunerve/qunerve/internal/security/identity"
	"github.com/qunerve/qunerve/internal/security/layout"
)

// BadgeStatus is what security status reports about one issued badge: enough
// to diagnose it, and nothing that could be used to act as it. It never
// carries credentials, key material, or any other badge content — only the
// claims a verified badge exposes through Kind/Name/NotAfter, plus whether it
// verified at all.
type BadgeStatus struct {
	Kind     layout.Kind
	Name     string
	NotAfter time.Time
	Expired  bool
	// Problem is set instead of the fields above when the badge did not
	// parse or verify — a redacted description (badge.ErrMalformed,
	// ErrSignature, and friends carry no secret state), never the raw error
	// from a lower layer that might.
	Problem string
}

// Report is what qunerve security status prints. Producing one performs no
// write of any kind — no recovery, no reissue, no repair — which is what
// keeps it safe to run at any time, including to diagnose the very state a
// writing command would refuse to touch.
type Report struct {
	Name string

	// PolicyMismatch is true when security.yaml's tls block no longer
	// matches the snapshot the deployment subtree was issued under. Open
	// refuses outright on this; Diagnose reports it because diagnosing it is
	// exactly what status is for.
	PolicyMismatch bool
	DeclaredPolicy Policy
	SnapshotPolicy Policy

	// SAN drift, in both directions: names security.yaml declares that the
	// issued certificate does not cover, and names the certificate covers
	// that are no longer declared.
	DeclaredSANs []string
	IssuedSANs   []string
	MissingSANs  []string
	ExtraSANs    []string
	// CertificateProblem is set if the broker certificate could not be read
	// or parsed at all, in which case the SAN fields above are empty rather
	// than wrong.
	CertificateProblem string
	// KeypairMismatch is true when broker/keypair/server-key.pem does not
	// correspond to server-cert.pem. The key is opened read-only to make
	// this check and never printed, copied, or otherwise exposed — knowing
	// that it disagrees with its certificate is reportable; the key itself
	// is not.
	KeypairMismatch bool

	// Leftover state from an interrupted certificate reissue. Diagnose
	// reports these; it does not clear them.
	KeypairPreviousPresent bool
	KeypairStagedPresent   bool

	SidecarBadges  []BadgeStatus
	OperatorBadges []BadgeStatus
}

// Diagnose reports on the domain rooted at dir without writing anything.
//
// It still fails outright when the domain cannot be meaningfully read at
// all — the two directions status exists to distinguish are "this domain has
// a problem" and "this is not a domain," and only the first is something a
// report can describe.
func Diagnose(dir string) (*Report, error) {
	paths := layout.NewDomain(dir)
	sec, snapshot, err := loadMetadata(dir, paths)
	if err != nil {
		return nil, err
	}
	declared, issued := sec.TLS.decode(), snapshot.TLS.decode()

	dep := paths.Deployment()
	r := &Report{
		Name:           sec.Name,
		PolicyMismatch: declared != issued,
		DeclaredPolicy: declared,
		SnapshotPolicy: issued,
		DeclaredSANs:   sec.Broker.CertificateSANs,
	}

	diagnoseCertificate(r, dep)
	diagnoseKeypairMatch(r, dep)
	diagnoseKeypairLeftovers(r, dep)

	// Badges are listed and, where possible, verified against this domain's
	// own verifier — the same anchor a project would resolve — but nothing
	// about their contents is read into the report beyond kind, name, and
	// expiry.
	verifier, verifierErr := readVerifier(dep)
	r.SidecarBadges = diagnoseBadges(dep, layout.KindSidecar, verifier, verifierErr)
	r.OperatorBadges = diagnoseBadges(dep, layout.KindOperator, verifier, verifierErr)

	return r, nil
}

func readVerifier(dep layout.Deployment) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(dep.TrustBadgeSigningPub())
	if err != nil {
		return nil, err
	}
	return identity.DecodeVerifier(data)
}

// diagnoseBadges lists every badge under kind's directory and reports what
// can be learned about each without exposing it: whether it verifies,
// whether it is expired, and its claimed kind and name.
func diagnoseBadges(dep layout.Deployment, kind layout.Kind, verifier ed25519.PublicKey, verifierErr error) []BadgeStatus {
	dir, err := dep.BadgeKindDir(kind)
	if err != nil {
		return nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}

	var out []BadgeStatus
	for _, entry := range entries {
		name, ok := layout.BadgeName(entry.Name())
		if !ok {
			continue
		}
		out = append(out, diagnoseOneBadge(dep, kind, name, verifier, verifierErr))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// diagnoseOneBadge parses and verifies one badge, reporting only what a
// verified badge exposes — kind, name, expiry — or a redacted description of
// why it did not verify. It never touches Credentials, and Token's claims are
// unreachable before Verify succeeds, so there is no path here that could
// leak one.
func diagnoseOneBadge(dep layout.Deployment, kind layout.Kind, name string, verifier ed25519.PublicKey, verifierErr error) BadgeStatus {
	if verifierErr != nil {
		return BadgeStatus{Kind: kind, Name: name, Problem: "badge verifier is unavailable"}
	}
	path, err := dep.Badge(kind, name)
	if err != nil {
		return BadgeStatus{Kind: kind, Name: name, Problem: "badge filename is invalid"}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return BadgeStatus{Kind: kind, Name: name, Problem: "badge is unreadable"}
	}
	tok, err := badge.Parse(data)
	if err != nil {
		return BadgeStatus{Kind: kind, Name: name, Problem: "badge is malformed"}
	}
	b, err := tok.Verify(verifier, time.Now())
	if err != nil {
		if errors.Is(err, badge.ErrExpired) {
			return BadgeStatus{Kind: kind, Name: name, Expired: true, Problem: "badge is expired or not yet valid"}
		}
		return BadgeStatus{Kind: kind, Name: name, Problem: "badge signature does not verify"}
	}
	if b.Kind() != kind {
		return BadgeStatus{Kind: kind, Name: name, Problem: fmt.Sprintf("filed as %s but signed as %s", kind, b.Kind())}
	}
	if b.Name() != name {
		return BadgeStatus{Kind: kind, Name: name, Problem: fmt.Sprintf("filed as %q but signed as %q", name, b.Name())}
	}
	return BadgeStatus{Kind: kind, Name: name, NotAfter: b.NotAfter()}
}

func diagnoseCertificate(r *Report, dep layout.Deployment) {
	data, err := os.ReadFile(dep.BrokerKeypair().Cert())
	if err != nil {
		r.CertificateProblem = "broker certificate is unreadable"
		return
	}
	block, _ := pem.Decode(data)
	if block == nil {
		r.CertificateProblem = "broker certificate is not valid PEM"
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		r.CertificateProblem = "broker certificate does not parse"
		return
	}

	issuedSet := make(map[string]bool, len(cert.DNSNames)+len(cert.IPAddresses))
	for _, name := range cert.DNSNames {
		r.IssuedSANs = append(r.IssuedSANs, name)
		issuedSet[name] = true
	}
	for _, ip := range cert.IPAddresses {
		r.IssuedSANs = append(r.IssuedSANs, ip.String())
		issuedSet[ip.String()] = true
	}
	declaredSet := make(map[string]bool, len(r.DeclaredSANs))
	for _, name := range r.DeclaredSANs {
		declaredSet[name] = true
		if !issuedSet[name] {
			r.MissingSANs = append(r.MissingSANs, name)
		}
	}
	for _, name := range r.IssuedSANs {
		if !declaredSet[name] {
			r.ExtraSANs = append(r.ExtraSANs, name)
		}
	}
	sort.Strings(r.MissingSANs)
	sort.Strings(r.ExtraSANs)
}

// diagnoseKeypairMatch opens server-key.pem read-only — never for writing,
// never copied elsewhere — solely to confirm it still corresponds to
// server-cert.pem. This is the production verification assigned to security
// status: it reports a mismatch, and reports it as a boolean, never as the
// key bytes that revealed it.
func diagnoseKeypairMatch(r *Report, dep layout.Deployment) {
	certPEM, err := os.ReadFile(dep.BrokerKeypair().Cert())
	if err != nil {
		return // already reported by diagnoseCertificate
	}
	keyPEM, err := os.ReadFile(dep.BrokerKeypair().Key())
	if err != nil {
		r.KeypairMismatch = true
		return
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		r.KeypairMismatch = true
	}
}

func diagnoseKeypairLeftovers(r *Report, dep layout.Deployment) {
	if _, err := os.Stat(dep.BrokerKeypairPrevious().Dir()); err == nil {
		r.KeypairPreviousPresent = true
	}
	if _, err := os.Stat(dep.BrokerKeypairStaged().Dir()); err == nil {
		r.KeypairStagedPresent = true
	}
}
