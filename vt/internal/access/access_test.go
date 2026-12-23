package access

import (
	"context"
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

// hangingAuthorizer hangs on one vehicle until released, and answers the rest.
type hangingAuthorizer struct {
	hangOn  string
	release chan struct{}
	calls   atomic.Int32
}

func (h *hangingAuthorizer) Authorize(_ context.Context, _, veh string, _ []string) (*delegation.Coverage, error) {
	if veh == h.hangOn {
		h.calls.Add(1)
		<-h.release
	}
	return &delegation.Coverage{Historical: map[string]delegation.Set{"telemetry:read": delegation.All()}}, nil
}

// The org host hanging on one vehicle holds that vehicle's messages only
// briefly, and nobody else's, however many of them there are.
func TestCheckHangHoldsOnlyItsVehicleBriefly(t *testing.T) {
	t.Parallel()
	auth := &hangingAuthorizer{hangOn: vehicle, release: make(chan struct{})}
	c := NewChecker(auth, Config{})
	c.maxWait = 20 * time.Millisecond
	abilities := []string{"telemetry:read"}

	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			_, err := c.Check(context.Background(), owner, vehicle, abilities, time.Now())
			assert.ErrorIs(t, err, ErrUnavailable)
			assert.ErrorIs(t, err, vtnats.ErrUpstream)
		})
	}
	got, err := c.Check(context.Background(), owner, "did:dimo:other", abilities, time.Now())
	require.NoError(t, err)
	assert.Equal(t, Allowed, got)
	wg.Wait()
	assert.Equal(t, int32(1), auth.calls.Load(), "asked once, not once a message")

	// Its answer, when it comes, is there for the redelivery.
	close(auth.release)
	require.Eventually(t, func() bool {
		got, err := c.Check(context.Background(), owner, vehicle, abilities, time.Now())
		return err == nil && got == Allowed
	}, 5*time.Second, time.Millisecond)
	assert.Equal(t, int32(1), auth.calls.Load())
}

// Once a question went unanswered for the whole wait, only MaxWaiting checks at
// a time wait that long; the others give up soon, whichever vehicle they are
// about, and the answer still lands.
func TestCheckFewWaitLongAtOnceWhileTheHostHangs(t *testing.T) {
	t.Parallel()
	auth := &slowAuthorizer{release: make(chan struct{})}
	c := NewChecker(auth, Config{MaxWaiting: 2})
	check := func(i int) error {
		_, err := c.Check(context.Background(), owner, fmt.Sprintf("did:dimo:v%d", i), []string{"telemetry:read"}, time.Now())
		return err
	}
	c.maxWait = 20 * time.Millisecond
	require.Error(t, check(0), "the host hangs")
	c.maxWait = maxAskWait

	var gaveUp, answered atomic.Int32
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if err := check(i + 1); err != nil {
				assert.ErrorIs(t, err, vtnats.ErrUpstream)
				assert.NotErrorIs(t, err, vtnats.ErrLimited)
				gaveUp.Add(1)
				return
			}
			answered.Add(1)
		})
	}
	require.Eventually(t, func() bool { return gaveUp.Load() == 18 }, 2*time.Second, time.Millisecond, "well before the full wait")
	close(auth.release)
	wg.Wait()
	assert.Equal(t, int32(2), answered.Load())
	require.Eventually(t, func() bool {
		for i := range 21 {
			if check(i) != nil {
				return false
			}
		}
		return true
	}, time.Second, 5*time.Millisecond)
	assert.Equal(t, int32(21), auth.calls.Load(), "each asked once")
}

// A host that takes its time is waited for, however many checks do.
func TestCheckSlowHostIsWaitedFor(t *testing.T) {
	t.Parallel()
	host := newOrgHost(t, func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(3 * quickWait)
		_, _ = w.Write([]byte(`{"historical":{"telemetry:read":[[null,null]]}}`))
	})
	c := NewChecker(host, Config{MaxWaiting: 2})
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			got, err := c.Check(context.Background(), fmt.Sprintf("did:dimo:owner%d", i), vehicle, []string{"telemetry:read"}, time.Now())
			assert.NoError(t, err)
			assert.Equal(t, Allowed, got)
		})
	}
	wg.Wait()
}

// slowAuthorizer answers when released, or fails when its context ends.
type slowAuthorizer struct {
	release chan struct{}
	calls   atomic.Int32
}

func (s *slowAuthorizer) Authorize(ctx context.Context, _, _ string, _ []string) (*delegation.Coverage, error) {
	s.calls.Add(1)
	select {
	case <-s.release:
		return &delegation.Coverage{Historical: map[string]delegation.Set{"telemetry:read": delegation.All()}}, nil
	case <-ctx.Done():
		return nil, transient(ctx.Err())
	}
}

// A host that hangs on everything is asked only so many questions at once, and
// a new one still gets asked.
func TestCheckOpenQuestionsAreBounded(t *testing.T) {
	t.Parallel()
	auth := &slowAuthorizer{release: make(chan struct{})}
	c := NewChecker(auth, Config{MaxWaiting: 1})
	c.maxWait = time.Nanosecond
	const extra = 50
	for i := range maxAsks + extra {
		_, err := c.Check(context.Background(), owner, fmt.Sprintf("did:dimo:v%d", i), []string{"telemetry:read"}, time.Now())
		require.Error(t, err)
	}
	c.mu.Lock()
	open := len(c.asks)
	_, first := c.asks[cacheKey(owner, "did:dimo:v0", []string{"telemetry:read"})]
	_, last := c.asks[cacheKey(owner, fmt.Sprintf("did:dimo:v%d", maxAsks+extra-1), []string{"telemetry:read"})]
	c.mu.Unlock()
	assert.Equal(t, maxAsks, open)
	assert.False(t, first, "the oldest are given up")
	assert.True(t, last)
	close(auth.release)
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

// Waiting for a turn is told apart from an outage only while the line can be
// expected to clear.
func TestUnansweredWhileLimited(t *testing.T) {
	t.Parallel()
	ago := func(d time.Duration) time.Time { return time.Now().Add(-d) }
	for name, tc := range map[string]struct {
		pace    pace
		limited bool
	}{
		"not limited":              {pace{since: ago(time.Second), okAt: ago(time.Second)}, false},
		"just begun":               {pace{on: true, since: ago(time.Second)}, true},
		"answering":                {pace{on: true, since: ago(time.Minute), okAt: ago(time.Second)}, true},
		"answering nothing":        {pace{on: true, since: ago(time.Minute), okAt: ago(time.Minute)}, false},
		"longer than a cold start": {pace{on: true, since: ago(catchUp + time.Second), okAt: ago(time.Second)}, false},
	} {
		c := NewChecker(&fakeAuthorizer{}, Config{})
		c.pace = tc.pace
		err := c.unanswered(errors.New("no answer yet"))
		assert.ErrorIs(t, err, ErrUnavailable, name)
		assert.ErrorIs(t, err, vtnats.ErrUpstream, name)
		assert.Equal(t, tc.limited, errors.Is(err, vtnats.ErrLimited), name)
	}
}
