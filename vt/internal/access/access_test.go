package access

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	owner   = "did:dimo:owner"
	vehicle = "did:dimo:vehicle"
)

// fakeAuthorizer answers with a fixed coverage or error and counts the asks.
type fakeAuthorizer struct {
	cov   *delegation.Coverage
	err   error
	calls int
	seen  []string
}

func (f *fakeAuthorizer) Authorize(_ context.Context, caller, veh string, abilities []string) (*delegation.Coverage, error) {
	f.calls++
	f.seen = append([]string{caller, veh}, abilities...)
	return f.cov, f.err
}

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func span(from, to string) delegation.Set {
	var f, t *time.Time
	if from != "" {
		v := at(from)
		f = &v
	}
	if to != "" {
		v := at(to)
		t = &v
	}
	return delegation.Span(f, t)
}

func TestCheckReadsTheWindowAtTheDataTimestamp(t *testing.T) {
	t.Parallel()
	abilities := []string{"telemetry:read", "location:precise"}
	// Telemetry for all of June and after; location for June only.
	auth := &fakeAuthorizer{cov: &delegation.Coverage{
		Vehicle: vehicle,
		Historical: map[string]delegation.Set{
			"telemetry:read":   span("2026-06-01T00:00:00Z", ""),
			"location:precise": span("2026-06-01T00:00:00Z", "2026-07-01T00:00:00Z"),
		},
	}}
	c := NewChecker(auth, Config{})

	for _, tc := range []struct {
		name      string
		abilities []string
		when      string
		want      Decision
	}{
		{"inside both windows", abilities, "2026-06-15T12:00:00Z", Allowed},
		{"before the grant began", abilities, "2026-05-31T23:59:59Z", Outside},
		{"after the location window closed", abilities, "2026-07-01T00:00:00Z", Outside},
		{"telemetry alone is still open then", []string{"telemetry:read"}, "2026-07-01T00:00:00Z", Allowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := c.Check(context.Background(), owner, vehicle, tc.abilities, at(tc.when))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestCheckAbilityTheCoverageDoesNotCarry(t *testing.T) {
	t.Parallel()
	auth := &fakeAuthorizer{cov: &delegation.Coverage{
		Historical: map[string]delegation.Set{"telemetry:read": delegation.All()},
	}}
	c := NewChecker(auth, Config{})
	got, err := c.Check(context.Background(), owner, vehicle, []string{"telemetry:read", "location:precise"}, time.Now())
	require.NoError(t, err)
	assert.Equal(t, Outside, got, "a coverage with no set for an ability covers no time of it")
}

func TestCheckRefusals(t *testing.T) {
	t.Parallel()
	for code, want := range map[string]Decision{
		"not_covered":    Denied,
		"revoked":        Denied,
		"deleted":        Denied,
		"exclusive_hold": Outside,
	} {
		t.Run(code, func(t *testing.T) {
			auth := &fakeAuthorizer{err: &Refusal{Code: code, Message: "no"}}
			c := NewChecker(auth, Config{})
			got, err := c.Check(context.Background(), owner, vehicle, []string{"telemetry:read"}, time.Now())
			require.NoError(t, err, "a refusal is an answer, not a failure")
			assert.Equal(t, want, got)
		})
	}
}

func TestCheckReusesAnAnswer(t *testing.T) {
	t.Parallel()
	auth := &fakeAuthorizer{cov: &delegation.Coverage{
		Historical: map[string]delegation.Set{"telemetry:read": delegation.All(), "location:precise": delegation.All()},
	}}
	c := NewChecker(auth, Config{})
	ctx := context.Background()

	for range 3 {
		got, err := c.Check(ctx, owner, vehicle, []string{"telemetry:read", "location:precise"}, time.Now())
		require.NoError(t, err)
		assert.Equal(t, Allowed, got)
	}
	assert.Equal(t, 1, auth.calls)

	// The same abilities in another order are the same question.
	_, err := c.Check(ctx, owner, vehicle, []string{"location:precise", "telemetry:read"}, time.Now())
	require.NoError(t, err)
	assert.Equal(t, 1, auth.calls)

	// Another vehicle is not.
	_, err = c.Check(ctx, owner, "did:dimo:other", []string{"telemetry:read", "location:precise"}, time.Now())
	require.NoError(t, err)
	assert.Equal(t, 2, auth.calls)
}

func TestCheckLeavesTheAbilitiesInOrder(t *testing.T) {
	t.Parallel()
	// The evaluator passes one shared slice per signal definition to many
	// goroutines, so the cache key must not be made by sorting it in place.
	abilities := []string{"telemetry:read", "location:precise"}
	auth := &fakeAuthorizer{cov: &delegation.Coverage{}}
	c := NewChecker(auth, Config{})
	_, err := c.Check(context.Background(), owner, vehicle, abilities, time.Now())
	require.NoError(t, err)
	assert.Equal(t, []string{"telemetry:read", "location:precise"}, abilities)
	assert.Equal(t, []string{owner, vehicle, "telemetry:read", "location:precise"}, auth.seen)
}

func TestCheckAnswersExpire(t *testing.T) {
	t.Parallel()
	auth := &fakeAuthorizer{err: &Refusal{Code: "not_covered"}}
	c := NewChecker(auth, Config{GrantTTL: time.Hour, RefusalTTL: 20 * time.Millisecond})
	ctx := context.Background()
	abilities := []string{"telemetry:read"}

	got, err := c.Check(ctx, owner, vehicle, abilities, time.Now())
	require.NoError(t, err)
	assert.Equal(t, Denied, got)

	// The grant is made; the refusal is still remembered.
	auth.err = nil
	auth.cov = &delegation.Coverage{Historical: map[string]delegation.Set{"telemetry:read": delegation.All()}}
	got, err = c.Check(ctx, owner, vehicle, abilities, time.Now())
	require.NoError(t, err)
	assert.Equal(t, Denied, got)

	require.Eventually(t, func() bool {
		got, err := c.Check(ctx, owner, vehicle, abilities, time.Now())
		return err == nil && got == Allowed
	}, time.Second, 5*time.Millisecond, "the new grant is seen once the refusal expires")
}

// A hold ends by itself. Its refusal is forgotten in DefaultRefusalTTL, however long
// others are remembered.
func TestCheckForgetsAHoldSooner(t *testing.T) {
	t.Parallel()
	for code, ttl := range map[string]time.Duration{"exclusive_hold": DefaultRefusalTTL, "not_covered": 5 * time.Minute} {
		c := NewChecker(&fakeAuthorizer{err: &Refusal{Code: code}}, Config{RefusalTTL: 5 * time.Minute})
		_, err := c.Check(t.Context(), owner, vehicle, []string{"telemetry:read"}, time.Now())
		require.NoError(t, err)
		_, until, ok := c.cache.GetWithExpiration(cacheKey(owner, vehicle, []string{"telemetry:read"}))
		require.True(t, ok)
		assert.WithinDuration(t, time.Now().Add(ttl), until, 5*time.Second, code)
	}
}

func TestCheckFailureIsNeverADenial(t *testing.T) {
	t.Parallel()
	down := fmt.Errorf("%w: org host: connection refused", ErrUnavailable)
	auth := &fakeAuthorizer{err: down}
	c := NewChecker(auth, Config{ErrorTTL: time.Hour})
	ctx := context.Background()

	_, err := c.Check(ctx, owner, vehicle, []string{"telemetry:read"}, time.Now())
	require.ErrorIs(t, err, ErrUnavailable)

	// Replayed without asking again, and still as a failure.
	_, err = c.Check(ctx, owner, vehicle, []string{"telemetry:read"}, time.Now())
	require.ErrorIs(t, err, ErrUnavailable)
	assert.Equal(t, 1, auth.calls)
}

func TestCheckFailureCacheOff(t *testing.T) {
	t.Parallel()
	auth := &fakeAuthorizer{err: fmt.Errorf("%w: down", ErrUnavailable)}
	c := NewChecker(auth, Config{ErrorTTL: -1})
	for range 2 {
		_, err := c.Check(context.Background(), owner, vehicle, []string{"telemetry:read"}, time.Now())
		require.Error(t, err)
	}
	assert.Equal(t, 2, auth.calls)
}

func TestCheckCancelledRequestIsNotRemembered(t *testing.T) {
	t.Parallel()
	auth := &fakeAuthorizer{err: fmt.Errorf("%w: org host: %w", ErrUnavailable, context.Canceled)}
	c := NewChecker(auth, Config{ErrorTTL: time.Hour})

	_, err := c.Check(context.Background(), owner, vehicle, []string{"telemetry:read"}, time.Now())
	require.Error(t, err)

	// A check that is over before it starts asks nothing, and its message is
	// delivered again.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = c.Check(ctx, owner, vehicle, []string{"telemetry:read"}, time.Now())
	require.ErrorIs(t, err, vtnats.ErrUpstream)
	assert.Equal(t, 1, auth.calls)

	// The next request asks again and gets the real answer.
	auth.err = nil
	auth.cov = &delegation.Coverage{Historical: map[string]delegation.Set{"telemetry:read": delegation.All()}}
	got, err := c.Check(context.Background(), owner, vehicle, []string{"telemetry:read"}, time.Now())
	require.NoError(t, err)
	assert.Equal(t, Allowed, got)
	assert.Equal(t, 2, auth.calls)
}

func TestDecideLiveAbility(t *testing.T) {
	t.Parallel()
	cov := &delegation.Coverage{Live: []string{"stream:live"}}
	assert.Equal(t, Allowed, decide(cov, []string{"stream:live"}, time.Now()))
	assert.Equal(t, Outside, decide(cov, []string{"command:unlock"}, time.Now()))
}

func TestCacheKey(t *testing.T) {
	t.Parallel()
	a := cacheKey("o", "v", []string{"b", "a"})
	b := cacheKey("o", "v", []string{"a", "b"})
	assert.Equal(t, a, b)
	assert.NotEqual(t, a, cacheKey("o", "v2", []string{"a", "b"}))
	assert.NotEqual(t, a, cacheKey("o2", "v", []string{"a", "b"}))
	assert.False(t, slices.Contains([]string{cacheKey("ov", "", nil)}, cacheKey("o", "v", nil)), "owner and vehicle do not run together")
}

func TestRefusalIsAnError(t *testing.T) {
	t.Parallel()
	var r *Refusal
	err := error(&Refusal{Code: "not_covered", Message: "no grant covers it"})
	require.True(t, errors.As(err, &r))
	assert.Contains(t, err.Error(), "not_covered")
	assert.False(t, errors.Is(err, ErrUnavailable))
}

// hangingAuthorizer never answers for the vehicles hangs says, and answers the
// rest after delay.
type hangingAuthorizer struct {
	hangs func(vehicle string) bool
	delay time.Duration
	calls atomic.Int32
}

func (h *hangingAuthorizer) Authorize(ctx context.Context, _, veh string, _ []string) (*delegation.Coverage, error) {
	h.calls.Add(1)
	if h.hangs(veh) {
		<-ctx.Done()
		return nil, transient(ctx.Err())
	}
	time.Sleep(h.delay)
	return &delegation.Coverage{Historical: map[string]delegation.Set{"telemetry:read": delegation.All()}}, nil
}

func checkOne(c *Checker, veh string) (Decision, error) {
	return c.Check(context.Background(), owner, veh, []string{"telemetry:read"}, time.Now())
}

// The org host hanging on one vehicle holds that vehicle's messages once, not
// each time, and nobody else's.
func TestCheckHangOnOneVehicleHoldsOnlyIt(t *testing.T) {
	t.Parallel()
	auth := &hangingAuthorizer{hangs: func(v string) bool { return v == vehicle }}
	c := NewChecker(auth, Config{ErrorTTL: 10 * time.Millisecond})
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			_, err := checkOne(c, vehicle)
			assert.ErrorIs(t, err, vtnats.ErrUpstream)
		})
	}
	time.Sleep(time.Second)
	got, err := checkOne(c, "did:dimo:other")
	require.NoError(t, err)
	assert.Equal(t, Allowed, got)
	wg.Wait()
	assert.Equal(t, int32(2), auth.calls.Load(), "asked once, not once a message")

	// A timeout is remembered longer than other failures, for timeoutTTL.
	time.Sleep(100 * time.Millisecond)
	started := time.Now()
	_, err = checkOne(c, vehicle)
	assert.ErrorIs(t, err, vtnats.ErrUpstream)
	assert.Less(t, time.Since(started), time.Second, "and not again right away")
	assert.Equal(t, int32(2), auth.calls.Load())
	_, err = checkOne(c, "did:dimo:third")
	assert.NoError(t, err, "the host answers others, so it is still asked")
}

// A host that fails fast is not hanging, though one question times out: it is
// asked on, and answers whom it can.
func TestCheckFailingHostIsStillAsked(t *testing.T) {
	t.Parallel()
	host := newOrgHost(t, func(w http.ResponseWriter, r *http.Request) {
		var req authorizeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Vehicle {
		case "did:dimo:hung":
			<-r.Context().Done()
		case "did:dimo:bad":
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			grantAll(w)
		}
	})
	c := NewChecker(host, Config{})
	hung := make(chan error, 1)
	go func() { _, err := checkOne(c, "did:dimo:hung"); hung <- err }()
	time.Sleep(askTimeout / 2)
	_, err := checkOne(c, "did:dimo:bad")
	require.ErrorIs(t, err, vtnats.ErrUpstream)
	require.Error(t, <-hung)
	_, err = checkOne(c, vehicle)
	assert.NoError(t, err)
}

// A host that answers nobody is not asked for a while: checks fail at once.
// Then it is asked again.
func TestCheckHangingHostIsLeftAlone(t *testing.T) {
	t.Parallel()
	var hanging atomic.Bool
	hanging.Store(true)
	auth := &hangingAuthorizer{hangs: func(string) bool { return hanging.Load() }}
	c := NewChecker(auth, Config{})
	_, err := checkOne(c, "did:dimo:first")
	require.Error(t, err)
	hanging.Store(false)
	started := time.Now()
	_, err = checkOne(c, vehicle)
	assert.ErrorIs(t, err, vtnats.ErrUpstream)
	assert.NotErrorIs(t, err, vtnats.ErrLimited)
	assert.Less(t, time.Since(started), time.Second)
	assert.Equal(t, int32(1), auth.calls.Load())
	require.Eventually(t, func() bool {
		got, err := checkOne(c, vehicle)
		return err == nil && got == Allowed
	}, hangPause+time.Second, 20*time.Millisecond)
}

// A 429 stops every question for as long as it says, and no longer. Answers
// already known still count.
func TestCheckPausesForRetryAfter(t *testing.T) {
	t.Parallel()
	auth := &fakeAuthorizer{cov: &delegation.Coverage{Historical: map[string]delegation.Set{"telemetry:read": delegation.All()}}}
	c := NewChecker(auth, Config{})
	_, err := checkOne(c, "did:dimo:known")
	require.NoError(t, err)
	auth.err = &BusyError{RetryAfter: 300 * time.Millisecond}
	started := time.Now()
	_, err = checkOne(c, vehicle)
	require.ErrorIs(t, err, vtnats.ErrLimited)
	auth.err = nil
	_, err = checkOne(c, "did:dimo:other")
	require.ErrorIs(t, err, vtnats.ErrLimited)
	require.ErrorIs(t, err, ErrUnavailable)
	assert.Equal(t, 2, auth.calls)
	_, err = checkOne(c, "did:dimo:known")
	require.NoError(t, err)
	time.Sleep(time.Until(started.Add(320 * time.Millisecond)))
	got, err := checkOne(c, vehicle)
	require.NoError(t, err, "a 429 is not remembered against the vehicle")
	assert.Equal(t, Allowed, got)
}

// A host that takes its time is waited for, however many checks do.
func TestCheckSlowHostIsWaitedFor(t *testing.T) {
	t.Parallel()
	c := NewChecker(&hangingAuthorizer{hangs: func(string) bool { return false }, delay: 300 * time.Millisecond}, Config{})
	var wg sync.WaitGroup
	for i := range 200 {
		wg.Go(func() {
			got, err := c.Check(context.Background(), fmt.Sprintf("did:dimo:owner%d", i), vehicle, []string{"telemetry:read"}, time.Now())
			assert.NoError(t, err)
			assert.Equal(t, Allowed, got)
		})
	}
	wg.Wait()
}

// A host that times out is remembered like any other failure.
func TestCheckTimeoutIsRemembered(t *testing.T) {
	t.Parallel()
	auth := &fakeAuthorizer{err: transient(context.DeadlineExceeded)}
	c := NewChecker(auth, Config{ErrorTTL: time.Hour})
	for range 2 {
		_, err := c.Check(context.Background(), owner, vehicle, []string{"telemetry:read"}, time.Now())
		require.ErrorIs(t, err, vtnats.ErrUpstream)
	}
	assert.Equal(t, 1, auth.calls)
}
