package broker

import (
	"fmt"
	"io"
	"os"
	"regexp"
	"time"

	"github.com/nats-io/nats-server/v2/server"
)

// Service wraps one embedded NATS server, constructed from an
// independently parsed effective configuration file: parsing,
// construction, the redacting logger, and the bounded readiness/shutdown
// operations below — nothing about bootstrap material, which this type
// never loads and never takes as input.
type Service struct {
	srv          *server.Server
	fatal        chan string
	configDigest string
}

// NewService parses effectivePath with the real NATS server configuration
// parser — independently of any parse the parent process may already have
// done, since the child must never start from state handed to it by
// another process — changes the current
// process's working directory to projectRoot so a relative jetstream
// store_dir in the parsed options resolves from there (the same
// resolution ValidateDevelopmentPosture itself performs by hand, since
// the NATS parser leaves store_dir as a raw, unresolved string), and
// constructs the embedded server with Qunerve's redacting logger already
// installed.
//
// It never opens bootstrap material and takes none as input: only
// effectivePath and projectRoot are read.
//
// A tls block in effectivePath — present under security: required,
// absent under security: none — is enough on its own to verify the
// server's certificate and private key form a matching pair:
// nats-server's own parser calls tls.LoadX509KeyPair while it parses
// "tls { cert_file: ...; key_file: ... }", inside ProcessConfigFile
// itself, and fails there on a mismatch. A second, hand-rolled keypair
// check would only risk drifting from what the server itself actually
// verifies — this reuses the real check rather than approximating it.
func NewService(effectivePath, projectRoot string, logOutput io.Writer) (*Service, error) {
	opts, err := server.ProcessConfigFile(effectivePath)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", effectivePath, err)
	}

	if err := os.Chdir(projectRoot); err != nil {
		return nil, fmt.Errorf("change working directory to %s: %w", projectRoot, err)
	}

	srv, err := server.NewServer(opts)
	if err != nil {
		return nil, fmt.Errorf("construct NATS server: %w", err)
	}
	// Buffered by one: Fatalf sends at most the first fatal message and
	// never blocks waiting for a reader, since nats-server calls it from
	// its own internal goroutines and must not be made to hang on this
	// package's behalf.
	fatal := make(chan string, 1)
	// Installed before Start() is ever called (Start is the caller's own,
	// separate call below), so nothing the server logs during startup
	// escapes redaction.
	srv.SetLoggerV2(redactingLogger{out: logOutput, fatal: fatal}, opts.Debug, opts.Trace, opts.TraceVerbose)

	return &Service{srv: srv, fatal: fatal, configDigest: opts.ConfigDigest()}, nil
}

// ConfigDigest returns the digest nats-server itself computed while
// parsing effectivePath inside ProcessConfigFile — the exact same
// conf.ParseFileWithChecksDigest call internal/broker.ConfigDigest makes
// on the parent side, but captured from the one read this Service was
// actually constructed from, not a second, independent read of
// effectivePath. Comparing this value against a registered digest (as
// RunChild does before starting the embedded server) closes the gap a
// separate before-and-after "recompute the digest, then separately parse
// the file" sequence would leave open: an edit landing in between those
// two reads could make the file NewService actually parsed disagree with
// whatever the recomputed digest described.
func (s *Service) ConfigDigest() string { return s.configDigest }

// Fatal returns a channel that receives one redacted message whenever the
// embedded server calls its logger's Fatalf — nats-server uses this for a
// listener, resolver, or JetStream failure during startup that it treats
// as unrecoverable, but nats-server's own library code never terminates
// the process for it: that is left to whatever Logger the embedder
// installs (its own default binary calls os.Exit from outside this
// module). Left unhandled, the server can be left running partially
// started with no external sign that a fatal condition already occurred.
//
// Service does not act on a fatal message itself — from inside a Logger
// callback it has no way to run the child's own signal-safety and exit
// sequence (RunChild, in child.go). The child is the intended reader: it
// must treat a receive from this channel as the trigger to shut the
// server down and exit.
func (s *Service) Fatal() <-chan string {
	return s.fatal
}

// Start starts the embedded server. Server.Start is already internally
// asynchronous — it launches the server's own accept loops before
// returning — so a wrapper goroutine here would add nothing but hide a
// panic during startup instead of surfacing it on this call, which is why
// it is called directly rather than wrapped.
func (s *Service) Start() {
	s.srv.Start()
}

// ReadyForConnections reports whether the server is ready to accept
// client connections, waiting up to dur before giving up — bounded, so a
// caller (the child's own startup deadline) never blocks indefinitely on
// a server that never becomes ready.
func (s *Service) ReadyForConnections(dur time.Duration) bool {
	return s.srv.ReadyForConnections(dur)
}

// JetStreamEnabled reports whether the embedded server has JetStream
// enabled locally — the child's own confirmation that JetStream is
// configured on. It says nothing about whether JetStream is actually
// reachable or ready for real requests; that requires the parent's own
// client connection and API request (bootstrap.go's Bootstrap), which
// this method neither performs nor substitutes for.
func (s *Service) JetStreamEnabled() bool {
	return s.srv.JetStreamEnabled()
}

// Shutdown begins graceful shutdown of the embedded server.
func (s *Service) Shutdown() {
	s.srv.Shutdown()
}

// WaitForShutdown blocks until a previously started Shutdown has
// completed, or dur elapses first. It reports true if shutdown actually
// completed and false on timeout — Server.WaitForShutdown itself blocks
// unboundedly, which would let a broker that hangs mid-shutdown wedge
// whatever called this forever; a caller (the child's own exit sequence,
// for example) needs to know which one happened so it can force termination
// after a timeout rather than hang alongside the broker.
func (s *Service) WaitForShutdown(dur time.Duration) bool {
	done := make(chan struct{})
	go func() {
		s.srv.WaitForShutdown()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(dur):
		return false
	}
}

// redactPrivateKey, redactSeed, and redactJWT find the three shapes of
// secret a broker log must never carry in the clear: PEM private key
// blocks, NKey seeds (an NKey seed is a single token starting with 'S'
// followed by a role letter, then base32-alphabet characters, at least
// 56 in all), and JWT-encoded bodies — which cover badges,
// operator/account claims, and raw authentication payloads alike, since
// every one of those is itself a JWT.
var (
	redactPrivateKeyPattern = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	redactSeedPattern       = regexp.MustCompile(`\bS[A-Z][A-Za-z0-9]{54,}\b`)
	redactJWTPattern        = regexp.MustCompile(`\bey[A-Za-z0-9_-]+\.ey[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{10,}\b`)
)

// redact replaces every match of the three patterns above with a fixed
// marker naming what was removed, in an order chosen so a PEM block's own
// body — which can otherwise contain a run of characters a narrower
// pattern would partially match — is fully consumed first.
func redact(msg string) string {
	msg = redactPrivateKeyPattern.ReplaceAllString(msg, "[REDACTED PRIVATE KEY]")
	msg = redactSeedPattern.ReplaceAllString(msg, "[REDACTED SEED]")
	msg = redactJWTPattern.ReplaceAllString(msg, "[REDACTED JWT]")
	return msg
}

// redactingLogger implements github.com/nats-io/nats-server/v2/server.Logger,
// applying redact to every formatted line before it reaches out: every
// broker log must redact credentials, seeds, private keys, badge bodies,
// and raw authentication payloads, and a NATS server log line is the one
// place this process ever formats a message that might contain one.
type redactingLogger struct {
	out io.Writer
	// fatal receives Fatalf's message, redacted, in addition to it being
	// logged below — see Service.Fatal's doc comment for why logging
	// alone is not enough.
	fatal chan<- string
}

func (l redactingLogger) Noticef(format string, v ...any) { l.log("NOTICE", format, v...) }
func (l redactingLogger) Warnf(format string, v ...any)   { l.log("WARN", format, v...) }
func (l redactingLogger) Errorf(format string, v ...any)  { l.log("ERROR", format, v...) }
func (l redactingLogger) Debugf(format string, v ...any)  { l.log("DEBUG", format, v...) }
func (l redactingLogger) Tracef(format string, v ...any)  { l.log("TRACE", format, v...) }

// Fatalf logs like every other level, but also — unlike them — forwards
// the redacted message on l.fatal, non-blocking so a full or unread
// channel never stalls nats-server's own internal goroutine calling this.
// nats-server's library code treats a call here as unrecoverable but does
// not itself stop the server or the process; Service.Fatal is how that
// signal actually reaches something that can.
func (l redactingLogger) Fatalf(format string, v ...any) {
	msg := redact(fmt.Sprintf(format, v...))
	fmt.Fprintln(l.out, "FATAL: "+msg)
	if l.fatal != nil {
		select {
		case l.fatal <- msg:
		default:
		}
	}
}

func (l redactingLogger) log(level, format string, v ...any) {
	fmt.Fprintln(l.out, level+": "+redact(fmt.Sprintf(format, v...)))
}
