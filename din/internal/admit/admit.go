// Package admit takes CloudEvents from a source: a relay that signs in with a
// certificate naming its DID and sends events about vehicles it holds a write
// grant for (docs/2026-10-24-sources.md in did-directory).
//
// Relays are the only way events reach din's connection port (the
// connection-license converter, which rewrote events, is retired). Nothing
// here rewrites the event. The source and, when it has a DID, the producer sign the header
// and the exact data, so din checks those signatures and the grant, then
// stores the event as sent. It adds two extensions of its own, which no
// signature covers: when the event arrived and which grant let it in.
package admit

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"regexp"
	"sync"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
	"github.com/DIMO-Network/node-services/din/internal/convert"
	"golang.org/x/sync/singleflight"
)

// Extensions din sets on every admitted event, replacing any the source sent.
const (
	// ArrivedAtAttr is when din received the event (RFC 3339, UTC). Writes
	// are checked at arrival, so this is the time the grant was live at; the
	// event's own time is the source's claim.
	ArrivedAtAttr = "arrivedat"
	// GrantAttr is the URI of the grant that let the source write, or empty
	// when the source is the vehicle's controller.
	GrantAttr = "grant"
)

var (
	// ErrForbidden is a source that may not write an event: a signature that
	// is missing or does not verify, or no grant covering the vehicle.
	ErrForbidden = errors.New("forbidden")
	// ErrUnavailable is a check din could not finish: the directory or the
	// org host did not answer. The source may retry.
	ErrUnavailable = errors.New("authorization unavailable")
	// ErrTooManyEvents is a request carrying more than MaxEvents events.
	// The source must split it; resending it unchanged cannot succeed.
	ErrTooManyEvents = errors.New("too many events")
	// ErrRateLimited is a relay over its events-per-second share. It may
	// retry after the delay in the *RateLimitedError.
	ErrRateLimited = errors.New("too many events a second")
)

// RateLimitedError is the answer to a request over a relay's event rate:
// ErrRateLimited, with how long until the same request would pass.
type RateLimitedError struct{ RetryAfter time.Duration }

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("%s: retry after %s", ErrRateLimited, e.RetryAfter.Round(time.Millisecond))
}

func (e *RateLimitedError) Is(target error) bool { return target == ErrRateLimited }

type chargeKey struct{}

// WithCharge returns a context whose Admit calls charge fn with the number
// of events a request carries, once the body parses and before any other
// check, so a request over budget costs no directory or org host call. A
// non-nil error from fn (a *RateLimitedError) refuses the request.
func WithCharge(ctx context.Context, fn func(events int) error) context.Context {
	return context.WithValue(ctx, chargeKey{}, fn)
}

// Charge spends n events against ctx's WithCharge function; nil without one.
func Charge(ctx context.Context, n int) error {
	if fn, ok := ctx.Value(chargeKey{}).(func(int) error); ok {
		return fn(n)
	}
	return nil
}

// didSyntax is a DID with no path, query or fragment and no percent-encoding.
// The subject becomes part of blob keys (split.buildBlobKey), so it may not
// carry a "/".
var didSyntax = regexp.MustCompile(`^did:[a-z0-9]+:[A-Za-z0-9._:-]*[A-Za-z0-9._-]$`)

// abilities is what writing each event type takes. Every type din accepts
// from sources is telemetry for now; fingerprints and the rest may want
// their own *:write later.
var abilities = map[string]string{
	cloudevent.TypeStatus:      "telemetry:write",
	cloudevent.TypeSignals:     "telemetry:write",
	cloudevent.TypeEvents:      "telemetry:write",
	cloudevent.TypeFingerprint: "telemetry:write",
	cloudevent.TypeRawStatus:   "telemetry:write",
}

// Authorizer finds the grant that lets source exercise abilities on vehicle
// now. It returns a *Refusal when there is none.
type Authorizer interface {
	Authorize(ctx context.Context, source, vehicle string, abilities []string) (string, error)
}

// Admitter checks and stamps events from sources.
type Admitter struct {
	// Keys finds signing keys; provenance.DIDKeys over the directory.
	Keys provenance.Keys
	// Authorizer is the org host.
	Authorizer Authorizer
	// GrantTTL is how long an answer is reused for one (source, vehicle,
	// ability); RefusalTTL the same for a refusal. Defaults 1m and 10s.
	GrantTTL, RefusalTTL time.Duration
	// Now is the clock; time.Now when nil.
	Now func() time.Time
	// MaxEventAge and TimeSkew bound an event's time: it must lie within
	// [arrival-MaxEventAge, arrival+TimeSkew]. Defaults DefaultMaxEventAge
	// and DefaultTimeSkew.
	MaxEventAge, TimeSkew time.Duration
	// MaxEvents is the most events one request may carry; past it the
	// request is refused with ErrTooManyEvents. Default DefaultMaxEvents.
	MaxEvents int
	// Concurrency is how many directory or org host reads one request runs
	// at once. Default DefaultConcurrency.
	Concurrency int
	// Upstream, when set, paces every directory and org host call of every
	// request this Admitter serves, per relay and for all relays together;
	// New sets it to the default Pacer and shares it with the KeyCache. Each
	// caller takes its relay's turn on its own context before it starts or
	// joins a call; the call takes the global turn. A wait that would outlast
	// the caller's context (relay turn) or globalWaitTimeout (global turn) is
	// ErrUnavailable. Nil means no pacing.
	Upstream *Pacer

	// ProbeCaller is the caller Probe asks the org host about: din's own DID.
	ProbeCaller string

	// waiting, when set, is called by each caller once it waits on a shared
	// grant check, for tests.
	waiting func()
	grants  singleflight.Group

	mu    sync.Mutex
	cache map[cacheKey]cached
}

// Defaults for the Admitter's bounds.
const (
	// DefaultMaxEventAge is the oldest event time admitted: a year, the
	// sink's broken-clock window.
	DefaultMaxEventAge = 365 * 24 * time.Hour
	// DefaultTimeSkew is how far ahead of din's clock an event time may be.
	DefaultTimeSkew = 5 * time.Minute
	// DefaultMaxEvents is the most events one request may carry.
	DefaultMaxEvents = 1000
	// DefaultConcurrency is how many directory or org host reads one request
	// runs at once, so a batch's distinct producers and vehicles are not
	// checked one round trip at a time. It is per request: the pace all
	// requests together keep is Upstream's.
	DefaultConcurrency = 4
)

// grantReadTimeout bounds one org host check, counted from the end of its
// wait for a global turn. Like keyReadTimeout, the check is shared by every
// admission waiting on it, so it does not stop when one of them gives up.
const grantReadTimeout = 10 * time.Second

type cacheKey struct{ source, vehicle, ability string }

type cached struct {
	grant   string
	refusal error
	until   time.Time
}

// maxCached bounds the answer cache; past it expired answers are dropped
// first.
const maxCached = 100_000

// Admit parses body, one CloudEvent or a JSON array of them, sent by source,
// and returns the events ready to store. It admits all of them or none.
// Errors wrap convert.ErrValidation for a malformed event, ErrForbidden or
// ErrUnavailable, or ErrTooManyEvents.
//
// Every event's header and time are checked before any signature or grant,
// so a batch with one malformed event costs no directory or org host call.
func (a *Admitter) Admit(ctx context.Context, source string, body []byte) ([]cloudevent.RawEvent, error) {
	events, err := parse(body, cmp.Or(a.MaxEvents, DefaultMaxEvents))
	if err != nil {
		return nil, err
	}
	if err := Charge(ctx, len(events)); err != nil {
		return nil, err
	}
	ctx = withSource(ctx, source) // whose share of the upstream pace the calls take
	arrived := a.now().UTC()
	abilities := make([]string, len(events))
	for i := range events {
		if abilities[i], err = a.check(source, &events[i], arrived); err != nil {
			return nil, fmt.Errorf("event %d (%s): %w", i, events[i].ID, err)
		}
	}
	grants, failAt, err := a.verify(ctx, source, events, abilities)
	if err != nil {
		return nil, fmt.Errorf("event %d (%s): %w", failAt, events[failAt].ID, err)
	}
	for i := range events {
		if events[i].Extras == nil {
			events[i].Extras = map[string]any{}
		}
		events[i].Extras[ArrivedAtAttr] = arrived.Format(time.RFC3339Nano)
		events[i].Extras[GrantAttr] = grants[i]
	}
	return events, nil
}

// verify checks every event's signatures, then the grant for every distinct
// (vehicle, ability), and returns each event's grant. On failure it returns
// the index of the first failing event, by event order, and its error: the
// same answer a loop over the events one by one would give.
//
// Directory and org host reads run Concurrency at a time. Each distinct
// producer DID is resolved by the first event that names it, before the
// events that repeat it, which find it cached; a repeated (vehicle, ability)
// is asked once.
func (a *Admitter) verify(ctx context.Context, source string, events []cloudevent.RawEvent, abilities []string) ([]string, int, error) {
	limit := cmp.Or(a.Concurrency, DefaultConcurrency)
	var first, rest []int
	seen := map[string]bool{}
	for i := range events {
		if p := events[i].Producer; i == 0 || (p != source && !seen[p]) {
			seen[p] = true
			first = append(first, i)
			continue
		}
		rest = append(rest, i)
	}
	sig := func(i int) error { return a.signatures(ctx, &events[i]) }
	failAt, failErr := firstFailure(first, len(events), limit, sig)
	if at, err := firstFailure(rest, failAt, limit, sig); err != nil {
		failAt, failErr = at, err
	}

	// Grants, only for the events before the first bad signature: an event
	// past it does not change the answer.
	type grantKey struct{ vehicle, ability string }
	keyOf := make([]grantKey, failAt)
	owner := map[grantKey]int{} // the first event asking
	var asks []int
	for i := range failAt {
		k := grantKey{events[i].Subject, abilities[i]}
		keyOf[i] = k
		if _, ok := owner[k]; !ok {
			owner[k] = i
			asks = append(asks, i)
		}
	}
	answers := make([]string, len(events))
	if at, err := firstFailure(asks, failAt, limit, func(i int) error {
		grant, err := a.authorize(ctx, source, events[i].Subject, abilities[i])
		answers[i] = grant
		return err
	}); err != nil {
		failAt, failErr = at, err
	}
	if failErr != nil {
		return nil, failAt, failErr
	}
	grants := make([]string, len(events))
	for i := range events {
		grants[i] = answers[owner[keyOf[i]]]
	}
	return grants, 0, nil
}

// firstFailure runs fn for each index in idxs (ascending) on at most limit
// goroutines and returns the lowest index whose fn failed, with its error,
// or bound and nil. Indices are handed out in order and none at or past
// bound or a failure already seen is started, so every index below the
// returned one was run: the answer is the one a serial loop would give.
func firstFailure(idxs []int, bound, limit int, fn func(int) error) (int, error) {
	var (
		mu      sync.Mutex
		next    int
		failAt  = bound
		failErr error
		wg      sync.WaitGroup
	)
	for range min(limit, len(idxs)) {
		wg.Go(func() {
			for {
				mu.Lock()
				if next >= len(idxs) || idxs[next] >= failAt {
					mu.Unlock()
					return
				}
				i := idxs[next]
				next++
				mu.Unlock()
				if err := fn(i); err != nil {
					mu.Lock()
					if i < failAt {
						failAt, failErr = i, err
					}
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	return failAt, failErr
}

func parse(body []byte, maxEvents int) ([]cloudevent.RawEvent, error) {
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty body", convert.ErrValidation)
	}
	var events []cloudevent.RawEvent
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &events); err != nil {
			return nil, fmt.Errorf("%w: not a CloudEvent array: %w", convert.ErrValidation, err)
		}
	} else {
		var event cloudevent.RawEvent
		if err := json.Unmarshal(trimmed, &event); err != nil {
			return nil, fmt.Errorf("%w: not a CloudEvent: %w", convert.ErrValidation, err)
		}
		events = append(events, event)
	}
	if len(events) == 0 {
		return nil, fmt.Errorf("%w: no events", convert.ErrValidation)
	}
	if len(events) > maxEvents {
		return nil, fmt.Errorf("%w: %d in one request, at most %d", ErrTooManyEvents, len(events), maxEvents)
	}
	return events, nil
}

// check is what din can decide about ev without asking anyone: who sent it,
// its header, and its time. It returns the ability writing ev takes.
func (a *Admitter) check(source string, ev *cloudevent.RawEvent, arrived time.Time) (string, error) {
	if ev.Source != source {
		return "", fmt.Errorf("%w: source %q is not the certificate's %q", ErrForbidden, ev.Source, source)
	}
	if !didSyntax.MatchString(ev.Subject) {
		return "", fmt.Errorf("%w: subject must be the vehicle's DID", convert.ErrValidation)
	}
	ability, ok := abilities[ev.Type]
	if !ok {
		return "", fmt.Errorf("%w: unsupported type %q", convert.ErrValidation, ev.Type)
	}
	// The shared header checks, minus their defaults: din may not fill in a
	// signed field, so a header the defaults would change is incomplete.
	isBase64 := ev.DataBase64 != ""
	check := ev.CloudEventHeader
	check.Extras = nil
	if err := convert.ValidateHeadersAndSetDefaults(&check, source, "", isBase64); err != nil {
		return "", err
	}
	sent := ev.CloudEventHeader
	sent.Extras = nil
	if !reflect.DeepEqual(check, sent) {
		return "", fmt.Errorf("%w: id, time, subject, specversion and datacontenttype must all be set", convert.ErrValidation)
	}
	// The time partitions the stored row (by day) and makes it a vehicle's
	// latest, so a broken or runaway relay clock is refused here; the sink's
	// clamp does not touch signed relay events.
	if skew := cmp.Or(a.TimeSkew, DefaultTimeSkew); ev.Time.After(arrived.Add(skew)) {
		return "", fmt.Errorf("%w: time %s is more than %s ahead of din's clock", convert.ErrValidation, ev.Time.Format(time.RFC3339), skew)
	}
	if age := cmp.Or(a.MaxEventAge, DefaultMaxEventAge); ev.Time.Before(arrived.Add(-age)) {
		return "", fmt.Errorf("%w: time %s is more than %s old", convert.ErrValidation, ev.Time.Format(time.RFC3339), age)
	}
	return ability, nil
}

// signatures checks ev's source and producer signatures.
func (a *Admitter) signatures(ctx context.Context, ev *cloudevent.RawEvent) error {
	sigs := provenance.Signatures{
		Source:   extraString(ev.Extras, provenance.SourceSignatureAttr),
		Producer: extraString(ev.Extras, provenance.ProducerSignatureAttr),
	}
	h := provenance.Header{
		ID: ev.ID, Source: ev.Source, Producer: ev.Producer, Subject: ev.Subject,
		Type: ev.Type, Time: ev.Time, DataVersion: ev.DataVersion, DataContentType: ev.DataContentType,
	}
	if _, err := provenance.Verify(ctx, a.Keys, h, ev.Data, sigs); err != nil {
		return signatureError(err)
	}
	return nil
}

// signatureError sorts a provenance failure: the source's fault, or a
// directory that did not answer (any status but 200, 400, 404, 410 and 422,
// or a timeout).
func signatureError(err error) error {
	switch {
	case errors.Is(err, provenance.ErrInvalidHeader):
		return fmt.Errorf("%w: %w", convert.ErrValidation, err)
	case errors.Is(err, provenance.ErrMissingSignature), errors.Is(err, provenance.ErrWrongSigner),
		errors.Is(err, provenance.ErrBadSignature), errors.Is(err, provenance.ErrUnknownKey),
		directoryRefused(err):
		// directoryRefused: an unknown, deactivated or unusable DID. Cutting
		// a relay off is done by deactivating its DID, so that is final, not
		// an outage to retry.
		return fmt.Errorf("%w: %w", ErrForbidden, err)
	default:
		return fmt.Errorf("%w: checking signatures: %w", ErrUnavailable, err)
	}
}

func (a *Admitter) authorize(ctx context.Context, source, vehicle, ability string) (string, error) {
	key := cacheKey{source, vehicle, ability}
	if c, ok := a.cached(key); ok {
		return c.grant, c.refusal
	}
	// The caller's own relay share, on its own ctx, before it starts or
	// joins the check.
	if err := a.Upstream.takeShare(ctx); err != nil {
		return "", err
	}
	// Concurrent misses on one key ask the host once. A DID holds no NUL, so
	// the flight key is unambiguous.
	ch := a.grants.DoChan(source+"\x00"+vehicle+"\x00"+ability, func() (any, error) {
		if c, ok := a.cached(key); ok {
			return c, nil
		}
		return a.ask(ctx, key)
	})
	if a.waiting != nil {
		a.waiting()
	}
	select {
	case res := <-ch:
		if res.Err != nil {
			return "", res.Err
		}
		c := res.Val.(cached)
		return c.grant, c.refusal
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func (a *Admitter) cached(key cacheKey) (cached, bool) {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	c, ok := a.cache[key]
	return c, ok && now.Before(c.until)
}

// ask asks the host about key and caches a grant or a refusal; an outage is
// returned as the error and not remembered.
func (a *Admitter) ask(ctx context.Context, key cacheKey) (cached, error) {
	// The shared check's global turn, detached from the leader and bounded on
	// its own; the call then gets its full timeout.
	if err := a.Upstream.takeGlobal(ctx); err != nil {
		return cached{}, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), grantReadTimeout)
	defer cancel()
	now := a.now()
	grant, err := a.Authorizer.Authorize(ctx, key.source, key.vehicle, []string{key.ability})
	var refusal error
	switch {
	case err == nil:
	case errorsAsRefusal(err):
		refusal = fmt.Errorf("%w: %w", ErrForbidden, err)
	default:
		return cached{}, err
	}
	ttl := cmp.Or(a.GrantTTL, time.Minute)
	if refusal != nil {
		ttl = cmp.Or(a.RefusalTTL, 10*time.Second)
	}
	// Jittered, so the answers one batch fills do not all expire together.
	c := cached{grant: grant, refusal: refusal, until: now.Add(jittered(ttl))}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cache == nil {
		a.cache = map[cacheKey]cached{}
	}
	if _, ok := a.cache[key]; !ok && len(a.cache) >= maxCached {
		makeRoom(a.cache, maxCached, now, func(c cached) time.Time { return c.until })
	}
	a.cache[key] = c
	return c, nil
}

// jittered is d moved at random by up to 10% either way.
func jittered(d time.Duration) time.Duration {
	spread := d / 10
	if spread <= 0 {
		return d
	}
	return d - spread + rand.N(2*spread+1)
}

func (a *Admitter) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func extraString(extras map[string]any, name string) string {
	s, _ := extras[name].(string)
	return s
}
