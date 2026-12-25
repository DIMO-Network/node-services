package checks

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/internal/pgtest"

	"github.com/DIMO-Network/node-services/relay/internal/links"
	"github.com/DIMO-Network/node-services/relay/internal/worldtest"
)

const (
	atOnce = time.Millisecond // a pass that needn't be slow
	day    = 24 * time.Hour
)

func newGrants(t *testing.T, w *worldtest.World) *Grants {
	t.Helper()
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	return &Grants{OrgHost: w.OrgHost.URL, HTTP: http.DefaultClient, Token: func(context.Context) (string, error) { return "tok", nil }, Key: key}
}

func carOf(token uint64) string { return did("car" + letters(token)) }

// granted connects cars from to to of controller, each with a grant.
func granted(t *testing.T, w *worldtest.World, s *links.Store, controller string, from, to uint64) {
	t.Helper()
	for n := from; n <= to; n++ {
		_, _, err := s.Connect(t.Context(), links.Link{TokenID: n, VehicleDID: carOf(n), NodeID: "a", Controller: controller, Owner: wallet(1)})
		require.NoError(t, err)
		w.SetGrants(carOf(n), worldtest.Grant(controller, carOf(n)))
	}
}

// without is the cars that nothing is sent of for want of a grant.
func without(t *testing.T, s *links.Store) []uint64 {
	t.Helper()
	all, err := s.All(t.Context())
	require.NoError(t, err)
	out := []uint64{}
	for _, l := range all {
		if l.RefusedSince != nil {
			out = append(out, l.TokenID)
		}
	}
	return out
}

// unseenFor makes it d longer that the grants in the database at url were seen.
func unseenFor(t *testing.T, url string, d time.Duration) {
	t.Helper()
	db, err := pgx.Connect(t.Context(), url)
	require.NoError(t, err)
	defer func() { _ = db.Close(context.Background()) }()
	_, err = db.Exec(t.Context(), `UPDATE links SET grant_ok_at = grant_ok_at - $1::interval`, d)
	require.NoError(t, err)
}

// complete is whether pass counts as a complete one.
func complete(t *testing.T, s *links.Store, pass func()) bool {
	t.Helper()
	before, _, err := s.Checks(t.Context())
	require.NoError(t, err)
	pass()
	after, _, err := s.Checks(t.Context())
	require.NoError(t, err)
	return after.GrantAge < before.GrantAge
}

func TestGrantPass(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	g := newGrants(t, w)
	pass := func(limit time.Duration) error { return GrantPass(t.Context(), s, g, atOnce, limit) }
	require.NoError(t, pass(day), "nothing is connected")
	granted(t, w, s, did("fleet"), 1, 250)
	require.True(t, complete(t, s, func() { require.NoError(t, pass(day)) }))
	assert.Empty(t, without(t, s))

	w.SetGrants(carOf(7), worldtest.Revoked(did("fleet"), carOf(7)))
	w.SetGrants(carOf(8))
	w.SetGrants(carOf(9), worldtest.Grant(did("stranger"), carOf(9)))
	w.Down("orghost", true)
	require.False(t, complete(t, s, func() { require.Error(t, pass(day)) }))
	assert.Empty(t, without(t, s), "a failed question says nothing")
	w.Down("orghost", false)
	require.NoError(t, pass(day))
	assert.Equal(t, []uint64{7, 8, 9}, without(t, s))

	w.SetGrants(carOf(8), worldtest.Grant(did("fleet"), carOf(8)))
	require.NoError(t, pass(day))
	assert.Equal(t, []uint64{7, 9}, without(t, s))
	require.NoError(t, pass(0))
	got := states(t, s)
	assert.Equal(t, "stopped no-grant", got[7])
	assert.Equal(t, "linked", got[8])
}

// The org host lost its records, all or most: that says nothing about any vehicle.
func TestGrantPass_OrgHostLostItsRecords(t *testing.T) {
	for name, controller := range map[string]func(n uint64) string{
		"one fleet's":   func(uint64) string { return did("fleet") },
		"many people's": func(n uint64) string { return did("person" + letters(n)) },
	} {
		t.Run(name, func(t *testing.T) {
			w, s := worldtest.New(t), newStore(t)
			g := newGrants(t, w)
			const cars = 105 // two parts, and a small one would be believed
			for n := uint64(1); n <= cars; n++ {
				granted(t, w, s, controller(n), n, n)
				w.SetGrants(carOf(n))
			}
			require.False(t, complete(t, s, func() {
				require.ErrorContains(t, GrantPass(t.Context(), s, g, atOnce, day), "of 105 vehicles, the org host didn't answer about 0, and finds no grant for 105,")
			}), "after an hour nothing is sent")
			assert.Empty(t, without(t, s))

			// What it still holds counts: one was taken back, and one ran out.
			w.SetGrants(carOf(3), worldtest.Revoked(controller(3), carOf(3)))
			w.SetGrants(carOf(4), worldtest.Expired(controller(4), carOf(4)))
			require.Error(t, GrantPass(t.Context(), s, g, atOnce, day))
			assert.Equal(t, []uint64{3, 4}, without(t, s))

			for n := uint64(1); n <= cars; n++ {
				w.SetGrants(carOf(n), worldtest.Grant(controller(n), carOf(n)))
			}
			require.True(t, complete(t, s, func() { require.NoError(t, GrantPass(t.Context(), s, g, atOnce, day)) }))
			assert.Empty(t, without(t, s))
		})
	}
}

// DIDs can be chosen, so some people's vehicles can all be asked about together. When
// none of those has a grant, everybody else's data goes on.
func TestGrantPass_SomeStandTogether(t *testing.T) {
	w := worldtest.New(t)
	s, url := newStoreAt(t)
	g := newGrants(t, w)
	const cars = 200
	var all []string
	for n := uint64(1); n <= cars; n++ {
		granted(t, w, s, did("person"+letters(n)), n, n)
		all = append(all, carOf(n))
	}
	slices.Sort(all)
	for _, car := range all[:cars/2] {
		w.SetGrants(car)
	}
	pass := func() {
		require.ErrorContains(t, GrantPass(t.Context(), s, g, atOnce, day), "finds no grant for 100,")
	}
	assert.True(t, complete(t, s, pass))
	assert.Empty(t, without(t, s))
	w.Unread(all[cars-1], true)
	assert.False(t, complete(t, s, pass), "it is sure of less than half")
	w.Unread(all[cars-1], false)

	// It isn't believed at once, but nobody's data goes on for more than an hour on that.
	unseenFor(t, url, 61*time.Minute)
	assert.True(t, complete(t, s, pass))
	assert.Len(t, without(t, s), cars/2)
	for _, n := range without(t, s) {
		assert.Contains(t, all[:cars/2], carOf(n))
	}

	// Nor do they stop the others when the org host can't read any of them.
	for _, car := range all[:cars/2] {
		w.Unread(car, true)
	}
	assert.True(t, complete(t, s, func() {
		require.ErrorContains(t, GrantPass(t.Context(), s, g, atOnce, day), "didn't answer about 100,")
	}))
}

// A fleet with most of the vehicles ends its permission, and somebody else ends theirs
// at the same time.
func TestGrantPass_FleetEndsItsPermission(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	g := newGrants(t, w)
	granted(t, w, s, did("fleet"), 1, 60)
	for n := uint64(61); n <= 90; n++ {
		granted(t, w, s, did("person"+letters(n)), n, n)
	}
	for n := uint64(1); n <= 61; n++ {
		w.SetGrants(carOf(n)) // no record of it is left, as for vehicles that left the fleet's tag
	}
	_ = GrantPass(t.Context(), s, g, atOnce, day)
	assert.Len(t, without(t, s), 60)
	require.NoError(t, GrantPass(t.Context(), s, g, atOnce, day))
	assert.Len(t, without(t, s), 61)

	// It has all of the vehicles, and takes its grants back one by one.
	w, s = worldtest.New(t), newStore(t)
	g = newGrants(t, w)
	granted(t, w, s, did("fleet"), 1, 60)
	for n := uint64(1); n <= 60; n++ {
		w.SetGrants(carOf(n), worldtest.Revoked(did("fleet"), carOf(n)))
	}
	require.NoError(t, GrantPass(t.Context(), s, g, atOnce, day))
	assert.Len(t, without(t, s), 60)
}

// The org host can't read one vehicle's records, ever. Its driver may have written too
// many: that must not end everybody's sending after an hour.
func TestGrantPass_OneThatCantBeAsked(t *testing.T) {
	w := worldtest.New(t)
	s, url := newStoreAt(t)
	g := newGrants(t, w)
	granted(t, w, s, did("fleet"), 1, 4)
	pass := func() { require.ErrorContains(t, GrantPass(t.Context(), s, g, atOnce, day), "didn't answer about") }
	w.Unread(carOf(1), true)
	assert.True(t, complete(t, s, pass))
	assert.Empty(t, without(t, s))
	unseenFor(t, url, 61*time.Minute)
	assert.True(t, complete(t, s, pass))
	assert.Equal(t, []uint64{1}, without(t, s), "that one alone isn't sent any more")
	w.Unread(carOf(1), false)
	require.NoError(t, GrantPass(t.Context(), s, g, atOnce, day))
	assert.Empty(t, without(t, s), "and goes on with the first answer")
	w.Unread(carOf(1), true)
	w.Unread(carOf(2), true)
	w.Unread(carOf(3), true)
	w.SetGrants(carOf(4))
	assert.False(t, complete(t, s, pass), "that is the org host")
	assert.Equal(t, []uint64{4}, without(t, s))
}

// One customer has most of the vehicles, and the org host can't read any of them.
func TestGrantPass_MostAreOfOneWhoCantBeAsked(t *testing.T) {
	w := worldtest.New(t)
	s, url := newStoreAt(t)
	g := newGrants(t, w)
	granted(t, w, s, did("fleet"), 1, 60)
	for n := uint64(61); n <= 100; n++ {
		granted(t, w, s, did("person"+letters(n)), n, n)
	}
	for n := uint64(1); n <= 60; n++ {
		w.Unread(carOf(n), true)
	}
	pass := func() { require.ErrorContains(t, GrantPass(t.Context(), s, g, atOnce, day), "didn't answer about 60,") }
	assert.True(t, complete(t, s, pass))
	unseenFor(t, url, 61*time.Minute)
	assert.True(t, complete(t, s, pass))
	assert.Len(t, without(t, s), 60)

	// Nor when they were given DIDs that are all asked about first.
	w = worldtest.New(t)
	s = newStore(t)
	g = newGrants(t, w)
	var all []string
	for n := uint64(1); n <= 500; n++ {
		all = append(all, carOf(n))
	}
	slices.Sort(all)
	for n := uint64(1); n <= 500; n++ {
		if slices.Index(all, carOf(n)) < 300 {
			granted(t, w, s, did("fleet"), n, n)
			w.Unread(carOf(n), true)
		} else {
			granted(t, w, s, did("person"+letters(n)), n, n)
		}
	}
	assert.True(t, complete(t, s, func() {
		require.ErrorContains(t, GrantPass(t.Context(), s, g, atOnce, day), "didn't answer about 300,")
	}))
}

// Each question to an org host that is down can take its whole time.
func TestGrantPass_OrgHostIsDown(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	g := newGrants(t, w)
	granted(t, w, s, did("fleet"), 1, 400)
	var asked atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		rw.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	g.OrgHost = srv.URL
	assert.False(t, complete(t, s, func() { require.ErrorContains(t, GrantPass(t.Context(), s, g, atOnce, day), "doesn't answer") }))
	assert.EqualValues(t, 300, asked.Load(), "no more than it takes to be sure")
	assert.Empty(t, without(t, s))
}

// The driver grants and connects again while the pass has the answer from before.
func TestGrantPass_ConnectedMeanwhile(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	g := newGrants(t, w)
	granted(t, w, s, did("fleet"), 1, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		connect(t, s, 1, wallet(1))
		_, _ = io.WriteString(rw, `{"delegations":[]}`)
	}))
	defer srv.Close()
	g.OrgHost = srv.URL
	require.NoError(t, GrantPass(t.Context(), s, g, atOnce, day))
	assert.Empty(t, without(t, s))
}

// Two pods do the pass at once, as when one takes over from another that hangs, while
// grants are taken back and given. The pass after that has everything right.
func TestGrantPass_TwoPods(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	g := newGrants(t, w)
	granted(t, w, s, did("fleet"), 1, 40)
	set := func(n uint64, given bool) {
		e := worldtest.Grant(did("fleet"), carOf(n))
		if !given {
			e = worldtest.Revoked(did("fleet"), carOf(n))
		}
		w.SetGrants(carOf(n), e)
	}
	var pods sync.WaitGroup
	for range 2 {
		pods.Go(func() {
			for range 5 {
				assert.NoError(t, GrantPass(t.Context(), s, g, atOnce, day))
			}
		})
	}
	for round := range uint64(20) {
		for n := uint64(1); n <= 40; n++ {
			set(n, (n+round)%3 == 0)
		}
		time.Sleep(2 * time.Millisecond)
	}
	pods.Wait()
	want := []uint64{}
	for n := uint64(1); n <= 40; n++ {
		set(n, n%4 != 0)
		if n%4 == 0 {
			want = append(want, n)
		}
	}
	require.NoError(t, GrantPass(t.Context(), s, g, atOnce, day))
	assert.Equal(t, want, without(t, s))
}

// The questions are spread, and come in the same order each time, so that every
// vehicle's turn comes as often as a pass does. A relay that was off asks faster.
func TestGrantPass_Pace(t *testing.T) {
	w, url := worldtest.New(t), pgtest.URL(t)
	s, err := links.Open(t.Context(), url, links.Limits{PerNode: 100, Total: 100})
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.StartFeed(t.Context(), 0))
	g := newGrants(t, w)
	for n := uint64(11); n >= 1; n-- { // the owner pass has another order
		granted(t, w, s, did("fleet"), n, n)
	}
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.URL.Query().Get("vehicle"))
		mu.Unlock()
		w.OrgHost.Config.Handler.ServeHTTP(rw, r)
	}))
	defer srv.Close()
	g.OrgHost = srv.URL
	pass := func(every time.Duration) (order []string, took time.Duration) {
		start := time.Now()
		require.NoError(t, GrantPass(t.Context(), s, g, every, day))
		took = time.Since(start)
		order, asked = asked, nil
		return order, took
	}
	order, took := pass(time.Hour)
	assert.InDelta(t, 2, took.Seconds(), 0.7, "5 a second")
	assert.True(t, slices.IsSorted(order))
	assert.Len(t, order, 11)
	_, took = pass(550 * time.Millisecond)
	assert.InDelta(t, 0.5, took.Seconds(), 0.4, "as many as it takes to be done in time")

	db, err := pgx.Connect(t.Context(), url)
	require.NoError(t, err)
	defer func() { _ = db.Close(context.Background()) }()
	_, err = db.Exec(t.Context(), `UPDATE checks SET grants_ok_at = now() - interval '16 minutes'`)
	require.NoError(t, err)
	_, took = pass(time.Hour)
	assert.InDelta(t, 0.5, took.Seconds(), 0.4, "nothing is sent before it is done")
}
