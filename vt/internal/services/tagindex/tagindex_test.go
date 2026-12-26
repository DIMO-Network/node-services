package tagindex

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	owner      = "did:dimo:owner"
	nightShift = "at://did:web:org.example/network.dimo.org.tag/night-shift"
	dayShift   = "at://did:web:org.example/network.dimo.org.tag/day-shift"
	nightGrant = "at://did:web:org.example/network.dimo.delegation/3night"
	dayGrant   = "at://did:web:org.example/network.dimo.delegation/3day"
)

var now = time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

// fakeRepo holds the tag subscriptions, as the repository returns them.
type fakeRepo struct {
	mu   sync.Mutex
	subs []*models.TagSubscription
	err  error
}

func (r *fakeRepo) InternalGetAllTagSubscriptions(context.Context) ([]*models.TagSubscription, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.subs), r.err
}

func (r *fakeRepo) subscribe(triggerID, metric, tag, grant string) {
	sub := &models.TagSubscription{TriggerID: triggerID, Tag: tag, Delegation: grant}
	sub.R = sub.R.NewStruct()
	sub.R.Trigger = &models.Trigger{ID: triggerID, OwnerDid: owner, Service: triggersrepo.ServiceSignal, MetricName: metric, Status: triggersrepo.StatusEnabled}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.subs = append(r.subs, sub)
}

// member is one vehicle of a tag: when it joined, and when it left if it did.
type member struct {
	vehicle string
	from    time.Time
	to      *time.Time
}

// fakeHost is an org host with tags. It gives pages of two vehicles, whatever
// is asked for.
type fakeHost struct {
	mu        sync.Mutex
	members   map[string][]member
	abilities map[string][]string // by tag; nil gives what is asked
	err       map[string]error    // by tag
	unread    map[string][]string
	asks      map[string]int // by delegation
	limits    []int
	atOnce    atomic.Int32
	most      atomic.Int32
	slow      time.Duration
}

func (h *fakeHost) AuthorizeTag(ctx context.Context, uri, caller, tag string, abilities []string, after string, limit int) (*access.TagAnswer, error) {
	if n := h.atOnce.Add(1); n > h.most.Load() {
		h.most.Store(n)
	}
	defer h.atOnce.Add(-1)
	if h.slow > 0 {
		select {
		case <-time.After(h.slow):
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %w", access.ErrUnavailable, ctx.Err())
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.asks == nil {
		h.asks = map[string]int{}
	}
	h.asks[uri]++
	h.limits = append(h.limits, limit)
	if err := h.err[tag]; err != nil {
		return nil, err
	}
	answer := &access.TagAnswer{Tag: tag, Delegation: uri, Abilities: abilities, At: now}
	if given, ok := h.abilities[tag]; ok {
		answer.Abilities = given
	}
	all := slices.Clone(h.members[tag])
	slices.SortFunc(all, func(a, b member) int { return compare(a.vehicle, b.vehicle) })
	for _, m := range all {
		if m.vehicle <= after {
			continue
		}
		if len(answer.Vehicles) == 2 {
			answer.Next = answer.Vehicles[1].Vehicle
			break
		}
		cov := &delegation.Coverage{Vehicle: m.vehicle, Historical: map[string]delegation.Set{}}
		for _, ability := range answer.Abilities {
			cov.Historical[ability] = delegation.Span(&m.from, m.to)
		}
		answer.Vehicles = append(answer.Vehicles, cov)
	}
	if after == "" {
		answer.Unread = h.unread[tag]
	}
	return answer, nil
}

func compare(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func (h *fakeHost) set(tag string, members ...member) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.members == nil {
		h.members = map[string][]member{}
	}
	h.members[tag] = members
}

func (h *fakeHost) fail(tag string, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err == nil {
		h.err = map[string]error{}
	}
	h.err[tag] = err
}

func in(vehicle string) member { return member{vehicle: vehicle, from: now.Add(-24 * time.Hour)} }

func left(vehicle string, ago time.Duration) member {
	to := now.Add(-ago)
	return member{vehicle: vehicle, from: now.Add(-24 * time.Hour), to: &to}
}

func newIndex(repo *fakeRepo, host *fakeHost) *Index {
	return New(repo, host, Config{}, zerolog.Nop())
}

func TestRefreshBuildsTheIndexFromEveryPage(t *testing.T) {
	t.Parallel()
	repo, host := &fakeRepo{}, &fakeHost{}
	repo.subscribe("hook-1", "vss.speed", nightShift, nightGrant)
	host.set(nightShift, in("did:dimo:v1"), in("did:dimo:v2"), in("did:dimo:v3"), in("did:dimo:v4"), in("did:dimo:v5"))
	x := newIndex(repo, host)
	require.NoError(t, x.Refresh(t.Context()))

	for i := 1; i <= 5; i++ {
		assert.Equal(t, []Match{{TriggerID: "hook-1", Tag: nightShift, Delegation: nightGrant}}, x.Lookup(fmt.Sprintf("did:dimo:v%d", i)))
	}
	assert.Empty(t, x.Lookup("did:dimo:other"))
	assert.Equal(t, 3, host.asks[nightGrant], "three pages of two")
	assert.Equal(t, []int{pageSize, pageSize, pageSize}, host.limits)
}

func TestAVehicleAddedToTheTagAppearsAndARemovedOneGoes(t *testing.T) {
	t.Parallel()
	repo, host := &fakeRepo{}, &fakeHost{}
	repo.subscribe("hook-1", "vss.speed", nightShift, nightGrant)
	host.set(nightShift, in("did:dimo:v1"), in("did:dimo:v2"))
	x := newIndex(repo, host)
	require.NoError(t, x.Refresh(t.Context()))
	assert.Empty(t, x.Lookup("did:dimo:v3"))

	// v3 joins. v1 left an hour ago: the host still lists it, with the time it
	// was in the tag. v2's membership is gone altogether.
	host.set(nightShift, left("did:dimo:v1", time.Hour), in("did:dimo:v3"))
	assert.Empty(t, x.Lookup("did:dimo:v3"), "not before the next refresh")
	require.NoError(t, x.Refresh(t.Context()))

	assert.Len(t, x.Lookup("did:dimo:v3"), 1)
	assert.Empty(t, x.Lookup("did:dimo:v1"))
	assert.Empty(t, x.Lookup("did:dimo:v2"))
}

// A vehicle that left a moment ago stays for its readings from before, which
// may still be on their way. Each is checked by its own timestamp.
func TestAVehicleThatJustLeftStaysForItsLateReadings(t *testing.T) {
	t.Parallel()
	repo, host := &fakeRepo{}, &fakeHost{}
	repo.subscribe("hook-1", "vss.speed", nightShift, nightGrant)
	host.set(nightShift, left("did:dimo:v1", lateReadings-time.Second), left("did:dimo:v2", lateReadings+time.Second))
	x := newIndex(repo, host)
	require.NoError(t, x.Refresh(t.Context()))
	assert.Len(t, x.Lookup("did:dimo:v1"), 1)
	assert.Empty(t, x.Lookup("did:dimo:v2"))
}

func TestAHostThatGivesNoAnswerKeepsTheMembersItHad(t *testing.T) {
	t.Parallel()
	repo, host := &fakeRepo{}, &fakeHost{}
	repo.subscribe("hook-1", "vss.speed", nightShift, nightGrant)
	repo.subscribe("hook-2", "vss.speed", dayShift, dayGrant)
	host.set(nightShift, in("did:dimo:v1"), in("did:dimo:v2"), in("did:dimo:v3"))
	host.set(dayShift, in("did:dimo:v9"))
	x := newIndex(repo, host)
	require.NoError(t, x.Refresh(t.Context()))

	for name, err := range map[string]error{
		"unreachable": fmt.Errorf("%w: %w: connection refused", access.ErrUnavailable, vtnats.ErrUpstream),
		"busy":        &access.BusyError{RetryAfter: time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			host.fail(nightShift, err)
			host.set(dayShift, in("did:dimo:v8"))
			require.NoError(t, x.Refresh(t.Context()))
			for _, vehicle := range []string{"did:dimo:v1", "did:dimo:v2", "did:dimo:v3"} {
				assert.Len(t, x.Lookup(vehicle), 1, "%s is kept", vehicle)
			}
			assert.Len(t, x.Lookup("did:dimo:v8"), 1, "the tag the host answers for is refreshed")
			assert.Empty(t, x.Lookup("did:dimo:v9"))
			host.set(dayShift, in("did:dimo:v9"))
		})
	}

	// Also when the answer stops half way through the pages.
	host.fail(nightShift, nil)
	host.set(nightShift, in("did:dimo:v1"), in("did:dimo:v2"), in("did:dimo:v3"), in("did:dimo:v4"))
	cut := &cutAfterFirstPage{fakeHost: host}
	x.host = cut
	require.NoError(t, x.Refresh(t.Context()))
	assert.Len(t, x.Lookup("did:dimo:v3"), 1)
	assert.Empty(t, x.Lookup("did:dimo:v4"), "a part of an answer replaces nothing")
}

// cutAfterFirstPage fails every page of the night shift but the first.
type cutAfterFirstPage struct{ *fakeHost }

func (h *cutAfterFirstPage) AuthorizeTag(ctx context.Context, uri, caller, tag string, abilities []string, after string, limit int) (*access.TagAnswer, error) {
	if tag == nightShift && after != "" {
		return nil, fmt.Errorf("%w: gone", access.ErrUnavailable)
	}
	return h.fakeHost.AuthorizeTag(ctx, uri, caller, tag, abilities, after, limit)
}

func TestARefusedDelegationHasNoMembers(t *testing.T) {
	t.Parallel()
	for _, code := range []string{"revoked", "not_found", "not_covered", "unauthorized", "not_valid"} {
		t.Run(code, func(t *testing.T) {
			t.Parallel()
			repo, host := &fakeRepo{}, &fakeHost{}
			repo.subscribe("hook-1", "vss.speed", nightShift, nightGrant)
			repo.subscribe("hook-2", "vss.speed", dayShift, dayGrant)
			host.set(nightShift, in("did:dimo:v1"), in("did:dimo:v2"))
			host.set(dayShift, in("did:dimo:v1"))
			x := newIndex(repo, host)
			require.NoError(t, x.Refresh(t.Context()))
			require.Len(t, x.Lookup("did:dimo:v1"), 2)

			host.fail(nightShift, &access.Refusal{Code: code, Message: "no"})
			require.NoError(t, x.Refresh(t.Context()))
			assert.Equal(t, []Match{{TriggerID: "hook-2", Tag: dayShift, Delegation: dayGrant}}, x.Lookup("did:dimo:v1"))
			assert.Empty(t, x.Lookup("did:dimo:v2"))
			assert.Len(t, repo.subs, 2, "the subscription itself stays")

			// The grant is given again under the same record.
			host.fail(nightShift, nil)
			require.NoError(t, x.Refresh(t.Context()))
			assert.Len(t, x.Lookup("did:dimo:v2"), 1)
		})
	}
}

// A delegation that gives a part of what the webhook needs covers nothing for
// it: the vehicles' windows are then for that part alone.
func TestADelegationWithoutEveryAbilityHasNoMembers(t *testing.T) {
	t.Parallel()
	repo, host := &fakeRepo{}, &fakeHost{abilities: map[string][]string{nightShift: {"telemetry:read"}}}
	// The location takes location:precise or :approximate, which the grant lacks.
	repo.subscribe("hook-1", "vss.currentLocationCoordinates", nightShift, nightGrant)
	repo.subscribe("hook-2", "vss.speed", nightShift, nightGrant)
	host.set(nightShift, in("did:dimo:v1"))
	x := newIndex(repo, host)
	require.NoError(t, x.Refresh(t.Context()))
	assert.Equal(t, []Match{{TriggerID: "hook-2", Tag: nightShift, Delegation: nightGrant}}, x.Lookup("did:dimo:v1"))
}

func TestLookupReturnsAMatchForEachWebhook(t *testing.T) {
	t.Parallel()
	repo, host := &fakeRepo{}, &fakeHost{}
	repo.subscribe("hook-1", "vss.speed", nightShift, nightGrant)
	repo.subscribe("hook-2", "vss.speed", nightShift, nightGrant)
	repo.subscribe("hook-3", "vss.speed", dayShift, dayGrant)
	// One webhook on two tags that both hold the vehicle covers it once.
	repo.subscribe("hook-1", "vss.speed", dayShift, dayGrant)
	host.set(nightShift, in("did:dimo:v1"), in("did:dimo:v2"))
	host.set(dayShift, in("did:dimo:v1"))
	x := newIndex(repo, host)
	require.NoError(t, x.Refresh(t.Context()))

	assert.ElementsMatch(t, []Match{
		{TriggerID: "hook-1", Tag: nightShift, Delegation: nightGrant},
		{TriggerID: "hook-2", Tag: nightShift, Delegation: nightGrant},
		{TriggerID: "hook-3", Tag: dayShift, Delegation: dayGrant},
	}, x.Lookup("did:dimo:v1"))
	assert.Len(t, x.Lookup("did:dimo:v2"), 2)
	assert.Equal(t, 1, host.asks[nightGrant], "two webhooks with the same question ask it once")
}

// The host could not say for a vehicle in one request: it keeps the place it
// had, and gets none it did not have.
func TestAVehicleTheHostCouldNotReadKeepsItsPlace(t *testing.T) {
	t.Parallel()
	repo, host := &fakeRepo{}, &fakeHost{}
	repo.subscribe("hook-1", "vss.speed", nightShift, nightGrant)
	host.set(nightShift, in("did:dimo:v1"), in("did:dimo:v2"))
	x := newIndex(repo, host)
	require.NoError(t, x.Refresh(t.Context()))

	host.set(nightShift, in("did:dimo:v1"))
	host.unread = map[string][]string{nightShift: {"did:dimo:v2", "did:dimo:v7"}}
	require.NoError(t, x.Refresh(t.Context()))
	assert.Len(t, x.Lookup("did:dimo:v2"), 1)
	assert.Empty(t, x.Lookup("did:dimo:v7"))
}

func TestAFailureToReadTheSubscriptionsLeavesTheIndexAsItWas(t *testing.T) {
	t.Parallel()
	repo, host := &fakeRepo{}, &fakeHost{}
	repo.subscribe("hook-1", "vss.speed", nightShift, nightGrant)
	host.set(nightShift, in("did:dimo:v1"))
	x := newIndex(repo, host)
	require.NoError(t, x.Refresh(t.Context()))

	repo.err = errors.New("the database is away")
	require.Error(t, x.Refresh(t.Context()))
	assert.Len(t, x.Lookup("did:dimo:v1"), 1)
}

func TestRefreshAsksAboutFewSubscriptionsAtOnce(t *testing.T) {
	t.Parallel()
	repo, host := &fakeRepo{}, &fakeHost{slow: 5 * time.Millisecond}
	for i := range 20 {
		tag := fmt.Sprintf("at://did:web:org.example/network.dimo.org.tag/t%d", i)
		repo.subscribe(fmt.Sprintf("hook-%d", i), "vss.speed", tag, nightGrant)
		host.set(tag, in(fmt.Sprintf("did:dimo:v%d", i)))
	}
	x := newIndex(repo, host)
	require.NoError(t, x.Refresh(t.Context()))
	assert.Len(t, x.Lookup("did:dimo:v19"), 1)
	assert.LessOrEqual(t, int(host.most.Load()), askAtOnce)
}

// After a subscription is made or removed, only the new one is asked about:
// the others wait for their round.
func TestScheduleRefreshAsksOnlyAboutWhatIsNew(t *testing.T) {
	t.Parallel()
	repo, host := &fakeRepo{}, &fakeHost{}
	repo.subscribe("hook-1", "vss.speed", nightShift, nightGrant)
	host.set(nightShift, in("did:dimo:v1"))
	host.set(dayShift, in("did:dimo:v2"))
	x := New(repo, host, Config{Every: time.Hour}, zerolog.Nop())
	require.NoError(t, x.Refresh(t.Context()))

	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); x.Run(ctx) }()

	repo.subscribe("hook-2", "vss.speed", dayShift, dayGrant)
	x.ScheduleRefresh()
	require.Eventually(t, func() bool { return len(x.Lookup("did:dimo:v2")) == 1 }, 5*time.Second, 5*time.Millisecond)
	assert.Len(t, x.Lookup("did:dimo:v1"), 1)

	// Unsubscribed: gone without a question.
	repo.mu.Lock()
	repo.subs = repo.subs[1:]
	repo.mu.Unlock()
	x.ScheduleRefresh()
	require.Eventually(t, func() bool { return len(x.Lookup("did:dimo:v1")) == 0 }, 5*time.Second, 5*time.Millisecond)
	assert.Len(t, x.Lookup("did:dimo:v2"), 1)

	stop()
	<-done
	host.mu.Lock()
	defer host.mu.Unlock()
	assert.Equal(t, map[string]int{nightGrant: 1, dayGrant: 1}, host.asks)
}

func TestRunRefreshesEveryInterval(t *testing.T) {
	t.Parallel()
	repo, host := &fakeRepo{}, &fakeHost{}
	repo.subscribe("hook-1", "vss.speed", nightShift, nightGrant)
	x := New(repo, host, Config{Every: 10 * time.Millisecond}, zerolog.Nop())
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); x.Run(ctx) }()

	assert.Empty(t, x.Lookup("did:dimo:v1"))
	host.set(nightShift, in("did:dimo:v1"))
	require.Eventually(t, func() bool { return len(x.Lookup("did:dimo:v1")) == 1 }, 5*time.Second, 5*time.Millisecond)
	stop()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not stop with its context")
	}
}
