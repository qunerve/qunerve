package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/qunerve/qunerve/internal/ports"
)

// Status is one of the four canonical runtime control-plane states. There
// is no separate idle/inactive value: a runtime is
// always either enforcing the state it last reconciled (Ready/Degraded) or
// not running yet/unable to start (Starting/Unreachable).
type Status int

const (
	StatusStarting Status = iota
	StatusReady
	StatusDegraded
	StatusUnreachable
)

func (s Status) String() string {
	switch s {
	case StatusStarting:
		return "starting"
	case StatusReady:
		return "ready"
	case StatusDegraded:
		return "degraded"
	case StatusUnreachable:
		return "unreachable"
	default:
		return "unknown"
	}
}

// RetryConfig bounds startup retry against the control KV. Limit == 0 means
// retry forever; DeadlineMs == 0 means no deadline, rely on Limit instead.
// Backoff includes full jitter so a fleet doesn't retry in lockstep after a
// shared outage.
type RetryConfig struct {
	Limit        int
	BackoffMs    int
	MaxBackoffMs int
	DeadlineMs   int
}

// ErrAlreadyStarted is returned by a second call to Start — concurrent or
// sequential, regardless of whether the first call succeeded or failed.
// Start is single-entry: it launches the report-draining
// worker and, on success, the main reconciliation loop, and nothing may
// launch either of those twice.
var ErrAlreadyStarted = errors.New("control: Start called more than once")

// statusReportTimeout bounds one delivery attempt to a StatusSink.
// statusQueueCapacity bounds how many pending events report will buffer
// before dropping the oldest — a burst larger than this is a sign of a
// slow or wedged sink, not a reason to block the reconciler.
const (
	statusReportTimeout = 5 * time.Second
	statusQueueCapacity = 64
)

// Reconciler is the state machine behind the runtime status model and
// reconciliation contract: applies snapshot-then-deltas in revision order,
// decodes the envelope, holds the effective-policy snapshot, drives bounded
// startup retry, and tracks this runtime's own status transitions.
type Reconciler struct {
	store       *Store
	keyOrPrefix string
	resolver    PolicyResolver
	retry       RetryConfig
	connected   func() bool
	sink        StatusSink
	log         *slog.Logger
	clock       Clock
	observer    Observer

	mu           sync.RWMutex
	snapshot     map[string]Envelope
	lastRevision map[string]uint64
	decision     decisionState
	status       Status

	startCalled atomic.Bool
	runStarted  atomic.Bool
	closed      atomic.Bool
	stopCh      chan struct{}
	doneCh      chan struct{}
	reportCh    chan StatusEvent
	watchCtx    context.Context
	cancelWatch context.CancelFunc
}

// decisionState is the effective policy and its freshness, published
// together as one value, swapped atomically as new revisions land —
// Decision reads all fields under a single lock so a caller never observes
// a policy from one moment paired with staleness/connectivity info from
// another.
type decisionState struct {
	policy         any
	appliedAt      time.Time // zero = never applied
	connected      bool
	disconnectedAt time.Time // zero while connected
}

// connected reports the underlying broker connection's health (e.g.
// NatsAdapter.Connected). It exists because a jetstream ordered-consumer
// watch resumes silently across an ordinary reconnect — its Updates channel
// only closes on a genuinely fatal failure — so Freshness().Connected and
// the Degraded transition must come from polling the connection directly,
// not from waiting on the watch to break. connected == nil means always
// connected (no polling), useful for tests exercising fatal-watch failures
// in isolation. sink is optional (nil disables status/audit reporting
// entirely); clock defaults to NewRealClock() when nil; observer is
// optional (nil means no freshness notifications are ever produced); log
// defaults to slog.Default() when nil.
func NewReconciler(store *Store, keyOrPrefix string, resolver PolicyResolver, retry RetryConfig, connected func() bool, sink StatusSink, clock Clock, observer Observer, log *slog.Logger) *Reconciler {
	if log == nil {
		log = slog.Default()
	}
	if clock == nil {
		clock = NewRealClock()
	}
	watchCtx, cancelWatch := context.WithCancel(context.Background())
	return &Reconciler{
		store:        store,
		keyOrPrefix:  keyOrPrefix,
		resolver:     resolver,
		retry:        retry,
		connected:    connected,
		sink:         sink,
		log:          log,
		clock:        clock,
		observer:     observer,
		snapshot:     map[string]Envelope{},
		lastRevision: map[string]uint64{},
		status:       StatusStarting,
		stopCh:       make(chan struct{}),
		doneCh:       make(chan struct{}),
		reportCh:     make(chan StatusEvent, statusQueueCapacity),
		watchCtx:     watchCtx,
		cancelWatch:  cancelWatch,
	}
}

// Start begins watching, blocking until the first snapshot is applied or
// the startup deadline/retry limit is exhausted. On success it launches the
// background loop that applies live deltas and reports StatusReady; on
// failure it reports StatusUnreachable and returns the last error observed.
// Start is single-entry: a second call, however it overlaps with the
// first, returns ErrAlreadyStarted without touching any reconciler state.
func (r *Reconciler) Start(ctx context.Context) error {
	if !r.startCalled.CompareAndSwap(false, true) {
		return ErrAlreadyStarted
	}
	// The report-draining worker starts before the first watch attempt, not
	// only on success alongside run — otherwise a startup failure queues
	// its own starting/unreachable events and nothing ever drains them.
	if r.sink != nil {
		go r.drainReports()
	}
	r.report(StatusEvent{Status: StatusStarting.String()})

	var deadline time.Time
	if r.retry.DeadlineMs > 0 {
		deadline = time.Now().Add(time.Duration(r.retry.DeadlineMs) * time.Millisecond)
	}

	var lastErr error
	for attempt := 1; ; attempt++ {
		watcher, err := r.attemptStart(ctx)
		if err == nil {
			r.setStatus(StatusReady)
			r.runStarted.Store(true)
			go r.run(watcher)
			return nil
		}
		lastErr = err
		if err := r.watchCtx.Err(); err != nil {
			return err
		}

		if r.retry.Limit > 0 && attempt >= r.retry.Limit {
			r.setStatus(StatusUnreachable)
			return fmt.Errorf("control store unreachable after %d attempts: %w", attempt, lastErr)
		}
		if !deadline.IsZero() && time.Now().After(deadline) {
			r.setStatus(StatusUnreachable)
			return fmt.Errorf("control store unreachable after startup deadline: %w", lastErr)
		}

		select {
		case <-time.After(jitteredBackoff(r.retry, attempt)):
		case <-ctx.Done():
			r.setStatus(StatusUnreachable)
			return ctx.Err()
		case <-r.watchCtx.Done():
			return r.watchCtx.Err()
		}
	}
}

// attemptStart makes one attempt to open a watch and consume it through to
// the first snapshot boundary. On any failure it cleans up its own watcher
// before returning, so a caller retrying never leaks one.
func (r *Reconciler) attemptStart(ctx context.Context) (ports.ControlWatcher, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The caller's context bounds startup, but it must not become the
	// lifetime context of the watcher returned on success. Runtime watchers
	// live until Close cancels watchCtx.
	watcher, err := r.store.Watch(r.watchCtx, r.keyOrPrefix)
	if err != nil {
		return nil, err
	}
	if err := r.awaitFirstSnapshot(ctx, watcher); err != nil {
		watcher.Stop()
		return nil, err
	}
	return watcher, nil
}

// Close stops the background watch loop, if one was started, and waits for
// it to exit. Idempotent: a second call is a no-op rather than a panic on an
// already-closed stopCh, since Close sits on an API boundary (Runtime.Close)
// where repeated cleanup is common. It signals the report-draining worker
// via the same stopCh but does not wait for it: a context timeout bounds
// how long a StatusSink.Report call can take, but cannot force a
// misbehaving third-party implementation to actually return, so waiting for
// it here would reintroduce the unbounded-blocking risk this design
// otherwise removes from shutdown. Close does wait for run, which is
// entirely within this package's control.
func (r *Reconciler) Close() error {
	if !r.startCalled.Load() || !r.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(r.stopCh)
	r.cancelWatch()
	if r.runStarted.Load() {
		<-r.doneCh
	}
	return nil
}

// Decision reads the current effective policy and its freshness together,
// as one consistent pair — never a policy from one moment mixed with
// staleness or connectivity information from another.
func (r *Reconciler) Decision() (any, Freshness) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var age time.Duration
	if !r.decision.appliedAt.IsZero() {
		age = r.clock.Now().Sub(r.decision.appliedAt)
	}
	return r.decision.policy, Freshness{
		Age:            age,
		Connected:      r.decision.connected,
		DisconnectedAt: r.decision.disconnectedAt,
	}
}

// Policy returns the current effective policy — the output of the last
// successful Resolve — or nil if none has resolved yet.
func (r *Reconciler) Policy() any {
	policy, _ := r.Decision()
	return policy
}

// Status returns this runtime's current control-plane status.
func (r *Reconciler) Status() Status {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.status
}

// Freshness returns a point-in-time snapshot of how stale the current
// policy is, computed now — never cached.
func (r *Reconciler) Freshness() Freshness {
	_, freshness := r.Decision()
	return freshness
}

// isConnected is run's own fast internal check — Decision copies and locks
// for external callers; run already holds no lock across select cases and
// needs only the one field.
func (r *Reconciler) isConnected() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.decision.connected
}

// markDisconnected records a connectivity-lost edge: DisconnectedAt is
// stamped only if it isn't already set, since a repeated observation of the
// same ongoing outage must not move the timestamp forward. setStatus is
// called unconditionally — its own dedup makes a repeated call here, e.g.
// from consecutive poll ticks during one outage, a no-op.
func (r *Reconciler) markDisconnected() {
	r.mu.Lock()
	r.decision.connected = false
	if r.decision.disconnectedAt.IsZero() {
		r.decision.disconnectedAt = r.clock.Now()
	}
	r.mu.Unlock()
	r.setStatus(StatusDegraded)
}

// setStatus assigns s and reports the transition, but only if s actually
// differs from the current status — otherwise concurrent signals that
// reach the same conclusion (the connectivity poll and a watch closure
// both observing "degraded" moments apart) would publish duplicate events.
func (r *Reconciler) setStatus(s Status) {
	r.mu.Lock()
	if r.status == s {
		r.mu.Unlock()
		return
	}
	r.status = s
	r.mu.Unlock()
	r.report(StatusEvent{Status: s.String()})
}

// report enqueues ev for asynchronous delivery. It never blocks: a full
// queue drops the oldest pending event to make room, rather than ever
// blocking Start, run's event loop, or shutdown on status delivery. A
// bounded timeout on the actual publish (drainReports) is not sufficient
// on its own — it bounds how long a call can take, not whether the caller
// waits for it — so delivery itself happens off this call's goroutine.
func (r *Reconciler) report(ev StatusEvent) {
	if r.sink == nil {
		return
	}
	select {
	case r.reportCh <- ev:
		return
	default:
	}
	select {
	case <-r.reportCh:
		r.log.Error("control: status report queue full, dropped the oldest pending event")
	default:
	}
	select {
	case r.reportCh <- ev:
	default: // lost a race with the drain goroutine; not worth retrying
	}
}

// drainReports is report's consumer, started once from Start before the
// first watch attempt. It owns every actual call to sink.Report, each
// bounded by statusReportTimeout, entirely off the caller paths report
// itself must never block.
func (r *Reconciler) drainReports() {
	for {
		select {
		case ev := <-r.reportCh:
			ctx, cancel := context.WithTimeout(context.Background(), statusReportTimeout)
			err := r.sink.Report(ctx, ev)
			cancel()
			if err != nil {
				r.log.Error("control: status report failed", "status", ev.Status, "key", ev.Key, "err", err)
			}
		case <-r.stopCh:
			return
		}
	}
}

// awaitFirstSnapshot replays watcher until the snapshot/delta boundary (a
// nil update marks it, per the jetstream KV watch contract) or ctx is done.
// Replay entries accumulate into a private candidate map, never touching
// r.snapshot directly — a concurrent Decision() call (a reconnect runs
// while the engine is already serving traffic, unlike the blocking cold
// start) must never observe a partially rebuilt policy, one key applied at
// a time. A malformed entry, or a candidate the resolver rejects, fails the
// whole replay instead of publishing an incomplete or unresolved result —
// there is no other in-progress-replay state to fall back to, so the
// caller (Start's startup retry, or run's reconnect retry) retries the
// whole replay instead.
func (r *Reconciler) awaitFirstSnapshot(ctx context.Context, watcher ports.ControlWatcher) error {
	candidate := map[string]Envelope{}
	revisions := map[string]uint64{}
	for {
		select {
		case update, ok := <-watcher.Updates():
			if !ok {
				return errors.New("watch closed before initial snapshot")
			}
			if update == nil {
				return r.publishSnapshot(candidate, revisions)
			}
			if err := applyToCandidate(candidate, revisions, update); err != nil {
				return fmt.Errorf("snapshot replay: %w", err)
			}
		case <-ctx.Done():
			return ctx.Err()
		case <-r.watchCtx.Done():
			return r.watchCtx.Err()
		}
	}
}

// applyToCandidate is awaitFirstSnapshot's replay-only counterpart to
// apply: same revision-ordering and tombstone rules, but it returns an
// error instead of logging and continuing on a malformed entry — a replay
// that can't fully decode must not be published at all — and it takes no
// receiver, since unlike apply it never touches reconciler state, only its
// own candidate and revisions maps.
func applyToCandidate(candidate map[string]Envelope, revisions map[string]uint64, update *ports.ControlEntry) error {
	if update.Revision <= revisions[update.Key] {
		return nil
	}
	revisions[update.Key] = update.Revision

	if update.Deleted {
		delete(candidate, update.Key)
		return nil
	}

	var env Envelope
	if err := json.Unmarshal(update.Value, &env); err != nil {
		return fmt.Errorf("malformed envelope at key %q, revision %d: %w", update.Key, update.Revision, err)
	}
	candidate[update.Key] = env
	return nil
}

// publishSnapshot resolves the completed candidate and, only on success,
// replaces r.snapshot, r.lastRevision, and the published decision as one
// atomic step — the single publish point for a full snapshot, cold start
// or reconnect alike. A resolution failure here fails the replay itself:
// there is no prior "this specific replay" state to fall back to, unlike a
// live delta's own resolve failure (apply), which simply declines that one
// update and leaves an already-valid snapshot and policy untouched. It
// also completes the connectivity fields: a successful publish is what
// "recovered" means.
func (r *Reconciler) publishSnapshot(candidate map[string]Envelope, revisions map[string]uint64) error {
	var policy any
	if r.resolver != nil {
		// A defensive copy, not the candidate itself: PolicyResolver's
		// contract already forbids Resolve from mutating what it's given,
		// but candidate is what gets published as r.snapshot moments from
		// now — a contract-violating resolver mutating it in place would
		// bake that corruption into the published snapshot permanently,
		// not just into one throwaway call.
		resolveInput := make(map[string]Envelope, len(candidate))
		for k, v := range candidate {
			resolveInput[k] = v
		}
		var err error
		policy, err = r.resolver.Resolve(resolveInput)
		if err != nil {
			return fmt.Errorf("resolve snapshot: %w", err)
		}
	}

	r.mu.Lock()
	r.snapshot = candidate
	r.lastRevision = revisions
	r.decision.policy = policy
	r.decision.appliedAt = r.clock.Now()
	r.decision.connected = true
	r.decision.disconnectedAt = time.Time{}
	r.mu.Unlock()
	return nil
}

// observeFreshness calls the configured Observer, if any, with the current
// Freshness and enqueues the returned event, if non-nil, through the same
// async report path every other StatusEvent uses. A nil observer makes this
// a no-op — most callers never set one.
func (r *Reconciler) observeFreshness() {
	if r.observer == nil {
		return
	}
	if ev := r.observer.Observe(r.Freshness()); ev != nil {
		r.report(*ev)
	}
}

// connectivityPollInterval bounds how quickly a broker outage is reflected
// in Status()/Freshness().Connected via polling (see NewReconciler's
// connected parameter doc).
const connectivityPollInterval = 500 * time.Millisecond

// run applies live deltas after the first snapshot until Close stops it. It
// also polls the underlying connection (if a connected func was supplied)
// to detect outages the watch itself won't surface, and treats both a
// closed watch and a poll-detected recovery through the same serialized
// reconnect procedure — a healthy transport poll alone is not proof this
// runtime has caught up with control state.
func (r *Reconciler) run(watcher ports.ControlWatcher) {
	defer close(r.doneCh)

	var poll *time.Ticker
	if r.connected != nil {
		poll = time.NewTicker(connectivityPollInterval)
		defer poll.Stop()
	}
	pollCh := func() <-chan time.Time {
		if poll == nil {
			return nil
		}
		return poll.C
	}()

	for {
		select {
		case <-pollCh:
			if !r.connected() {
				r.markDisconnected()
				r.observeFreshness()
				continue
			}
			if !r.isConnected() { // was degraded; the transport looks healthy again, but that alone is not proof — verify with a fresh replay before trusting it
				next, ok := r.recover(watcher)
				if !ok {
					return
				}
				watcher = next
			} else {
				r.observeFreshness()
			}
		case update, ok := <-watcher.Updates():
			if !ok {
				r.markDisconnected()
				next, ok := r.recover(watcher)
				if !ok {
					return
				}
				watcher = next
				continue
			}
			if update == nil {
				continue // a later boundary marker; nothing to do
			}
			r.apply(update)
		case <-r.stopCh:
			watcher.Stop()
			return
		}
	}
}

// recover stops watcher — a harmless no-op if it's already closed — and
// runs the same reconnect procedure regardless of what triggered the call:
// a closed watch channel or the poll observing recovery after an outage.
// This is the one place either trigger is allowed to open a new Watch, so
// a connection flap can never leave two watchers active or skip
// reconnect's jittered backoff.
func (r *Reconciler) recover(watcher ports.ControlWatcher) (ports.ControlWatcher, bool) {
	watcher.Stop()
	next := r.reconnect()
	return next, next != nil
}

// reconnect retries Watch with backoff until it succeeds or stopCh fires (in
// which case it returns nil). A watch reconnecting after a gap must apply a
// fresh snapshot rather than assume its in-memory state is still accurate,
// so the old snapshot is discarded and rebuilt from Watch's own initial
// replay before this runtime is reported Ready again — a key deleted during
// the gap produces no tombstone event on resume (the replay only emits
// currently-existing keys), so merging into the stale map instead of
// rebuilding it would leave that key's old rule enforced forever.
func (r *Reconciler) reconnect() ports.ControlWatcher {
	for attempt := 1; ; attempt++ {
		select {
		case <-r.stopCh:
			return nil
		case <-time.After(jitteredBackoff(r.retry, attempt)):
		}
		r.observeFreshness()
		watcher, err := r.store.Watch(r.watchCtx, r.keyOrPrefix)
		if err != nil {
			if r.watchCtx.Err() != nil {
				return nil
			}
			continue
		}
		if err := r.awaitFirstSnapshot(r.watchCtx, watcher); err != nil {
			watcher.Stop()
			if r.watchCtx.Err() != nil {
				return nil
			}
			continue
		}
		// publishSnapshot already set connected/disconnectedAt atomically;
		// only the status transition (and its report) remains here.
		r.setStatus(StatusReady)
		r.observeFreshness()
		return watcher
	}
}

// apply decodes one KV update and, only if the resulting snapshot still
// resolves, publishes the updated snapshot, revision, decision, and applied
// timestamp together. A resolver-rejected update must not
// leave its bad value sitting in r.snapshot, where every subsequent
// unrelated delta would resolve against it and could keep failing
// indefinitely — the same "retain, log, never wedge" contract the
// malformed-envelope branch already has, now honored by the
// resolver-rejection branch too. apply is only ever called from run's
// single event-processing goroutine, so nothing else can interleave a
// snapshot mutation between the initial revision check and the final
// publish — the read-then-write across two lock acquisitions needs no
// additional guard.
func (r *Reconciler) apply(update *ports.ControlEntry) {
	r.mu.RLock()
	if update.Revision <= r.lastRevision[update.Key] {
		r.mu.RUnlock()
		return
	}
	candidate := make(map[string]Envelope, len(r.snapshot))
	for k, v := range r.snapshot {
		candidate[k] = v
	}
	r.mu.RUnlock()

	if update.Deleted {
		delete(candidate, update.Key)
	} else {
		var env Envelope
		if err := json.Unmarshal(update.Value, &env); err != nil {
			r.log.Error("control: malformed envelope, retaining last valid value",
				"key", update.Key, "revision", update.Revision, "err", err)
			return
		}
		candidate[update.Key] = env
	}

	var policy any
	if r.resolver != nil {
		// Same defensive copy as publishSnapshot, and for the same reason:
		// candidate becomes r.snapshot on success, so Resolve must not be
		// handed the exact map that publication will use.
		resolveInput := make(map[string]Envelope, len(candidate))
		for k, v := range candidate {
			resolveInput[k] = v
		}
		var err error
		policy, err = r.resolver.Resolve(resolveInput)
		if err != nil {
			r.log.Error("control: policy resolution failed, retaining last effective policy and snapshot",
				"key", update.Key, "revision", update.Revision, "err", err)
			return
		}
	}

	r.mu.Lock()
	r.lastRevision[update.Key] = update.Revision
	r.snapshot = candidate
	r.decision.policy = policy
	r.decision.appliedAt = r.clock.Now()
	r.mu.Unlock()
	r.report(StatusEvent{Status: "applied", Key: update.Key, Revision: update.Revision})
}

// jitteredBackoff computes a full-jitter exponential backoff for attempt
// (1-indexed), capped at MaxBackoffMs.
func jitteredBackoff(retry RetryConfig, attempt int) time.Duration {
	base := time.Duration(retry.BackoffMs) * time.Millisecond
	maxBackoff := time.Duration(retry.MaxBackoffMs) * time.Millisecond
	if base <= 0 {
		base = time.Millisecond
	}
	shift := attempt - 1
	if shift > 20 {
		shift = 20 // avoid overflow; the cap below dominates long before this
	}
	d := base * time.Duration(1<<shift)
	if maxBackoff > 0 && d > maxBackoff {
		d = maxBackoff
	}
	if d <= 0 {
		return maxBackoff
	}
	return time.Duration(rand.Int64N(int64(d) + 1))
}
