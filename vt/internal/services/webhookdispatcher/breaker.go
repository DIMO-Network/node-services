package webhookdispatcher

import (
	"sync"
	"time"
)

// DefaultBreakerMaxKeys bounds a breaker's live entry count. Entries only
// exist for keys that are actively failing (a success deletes the entry), so
// this is a safety valve against a churn of dead targets, not a working-set
// sizing knob.
const DefaultBreakerMaxKeys = 8192

// DefaultBreakerCooldown is the fallback open duration when a non-positive cooldown is
// passed. A zero cooldown would make a tripped key close on the very next check (openUntil
// == now), silently disabling the breaker — so NewBreaker coerces it (finding #4c).
const DefaultBreakerCooldown = 30 * time.Second

// Breaker is a bounded, concurrency-safe keyed circuit breaker shared by the
// two finding-#3 fault-isolation mechanisms:
//
//   - #3(d) live failure gate, keyed by trigger ID: the dispatcher records
//     delivery failures/successes, and the listener's ShouldAttemptWebhook
//     consults Tripped() so a dead target stops being enqueued within
//     `cooldown`, instead of waiting for the ~5-min webhook-cache refresh to
//     reflect the failure count the dispatcher writes to Postgres.
//
//   - #3(e) receiver circuit breaker, keyed by owner and target URL: the queue
//     asks Admit() before it hands out a call, so one dead receiver doesn't
//     park a worker on JobTimeout for every job aimed at it.
//
// A key trips OPEN after `threshold` consecutive failures and stays so for
// `cooldown`. Then Admit lets one call through as a trial, and the others wait
// for what becomes of it. A success closes the key (and drops its entry,
// keeping the map bounded to currently-failing keys).
type Breaker struct {
	mu        sync.Mutex
	entries   map[string]*breakerEntry
	threshold int
	cooldown  time.Duration
	maxKeys   int
	now       func() time.Time // injectable for deterministic tests
}

type breakerEntry struct {
	failures  int
	openUntil time.Time // zero == closed
	trial     bool      // one is under way
	lastSeen  time.Time
}

// NewBreaker builds a breaker that opens after `threshold` consecutive
// failures and stays open for `cooldown`. maxKeys <= 0 uses
// DefaultBreakerMaxKeys.
func NewBreaker(threshold int, cooldown time.Duration, maxKeys int) *Breaker {
	if threshold < 1 {
		threshold = 1
	}
	if maxKeys < 1 {
		maxKeys = DefaultBreakerMaxKeys
	}
	if cooldown <= 0 {
		cooldown = DefaultBreakerCooldown
	}
	return &Breaker{
		entries:   make(map[string]*breakerEntry),
		threshold: threshold,
		cooldown:  cooldown,
		maxKeys:   maxKeys,
		now:       time.Now,
	}
}

// Tripped reports whether key is currently open, WITHOUT starting the
// half-open trial. Used by the enqueue-time gate, which only wants to observe
// breaker state, not advance it. A nil breaker is never tripped.
func (b *Breaker) Tripped(key string) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.entries[key]
	if !ok || e.openUntil.IsZero() {
		return false
	}
	return b.now().Before(e.openUntil)
}

// admission is what Admit says about a call.
type admission int

const (
	admitted admission = iota
	trial              // admitted, and the others wait until EndTrial
	later              // a trial is under way
	refused            // open
)

// Admit says what becomes of a call to key. Whoever gets trial calls EndTrial
// once the call is over. A nil breaker admits everything.
func (b *Breaker) Admit(key string) admission {
	if b == nil {
		return admitted
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.entries[key]
	if !ok || e.openUntil.IsZero() {
		return admitted
	}
	now := b.now()
	e.lastSeen = now
	switch {
	case now.Before(e.openUntil):
		return refused
	case e.trial:
		return later
	}
	e.trial = true
	return trial
}

// EndTrial lets the next call be the trial, if this one ended without a word from
// the receiver, as when it wasn't to be sent any more.
func (b *Breaker) EndTrial(key string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if e, ok := b.entries[key]; ok {
		e.trial = false
	}
}

// RecordFailure counts a failure for key and opens it once the consecutive
// failure count reaches the threshold.
func (b *Breaker) RecordFailure(key string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	e, ok := b.entries[key]
	if !ok {
		b.evictLocked(now)
		e = &breakerEntry{}
		b.entries[key] = e
	}
	e.lastSeen = now
	e.failures++
	if e.failures >= b.threshold {
		e.openUntil = now.Add(b.cooldown)
	}
}

// RecordSuccess closes key and reports whether it had failures. Deleting the
// entry (rather than zeroing it) keeps the map bounded to keys that are
// currently failing.
func (b *Breaker) RecordSuccess(key string) (wasFailing bool) {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	_, wasFailing = b.entries[key]
	delete(b.entries, key)
	return wasFailing
}

// evictLocked keeps the map under maxKeys before inserting a new entry. It
// first drops entries whose open window has fully elapsed (they'd close on
// next use anyway) and, if still at the cap, evicts the least-recently-seen
// key. Callers hold b.mu.
func (b *Breaker) evictLocked(now time.Time) {
	if len(b.entries) < b.maxKeys {
		return
	}
	var (
		oldestKey  string
		oldestSeen time.Time
	)
	for k, e := range b.entries {
		if e.openUntil.IsZero() || now.After(e.openUntil) {
			delete(b.entries, k)
			continue
		}
		if oldestSeen.IsZero() || e.lastSeen.Before(oldestSeen) {
			oldestSeen, oldestKey = e.lastSeen, k
		}
	}
	if len(b.entries) >= b.maxKeys && oldestKey != "" {
		delete(b.entries, oldestKey)
	}
}
