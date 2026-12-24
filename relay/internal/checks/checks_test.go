package checks

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"

	"github.com/DIMO-Network/node-services/relay/internal/links"
	"github.com/DIMO-Network/node-services/relay/internal/pgtest"
	"github.com/DIMO-Network/node-services/relay/internal/worldtest"
)

var (
	did    = worldtest.DID
	wallet = worldtest.Wallet
)

func TestOwners(t *testing.T) {
	w := worldtest.New(t)
	i := &Identity{URL: w.Identity.URL, HTTP: http.DefaultClient}
	w.SetOwner(1, "0x"+strings.ToUpper(wallet(0xab)[2:]))
	got, err := i.Owners(t.Context(), []uint64{1, 2})
	require.NoError(t, err)
	assert.Equal(t, map[uint64]string{1: wallet(0xab), 2: ""}, got)
	w.Down("identity", true)
	_, err = i.Owners(t.Context(), []uint64{1})
	assert.Error(t, err)

	// Anything but a clear answer about every token is no answer.
	for name, body := range map[string]string{
		"nothing":            `{}`,
		"null, no reason":    `{"data":{"v1":null}}`,
		"another code":       `{"data":{"v1":null},"errors":[{"path":["v1"],"extensions":{"code":"INTERNAL"}}]}`,
		"not found, deeper":  `{"data":{"v1":null},"errors":[{"path":["v1","owner"],"extensions":{"code":"NOT_FOUND"}}]}`,
		"an unrelated error": `{"data":{"v1":{"tokenId":1,"owner":"` + wallet(1) + `"}},"errors":[{"message":"x"}]}`,
		"another vehicle":    `{"data":{"v1":{"tokenId":2,"owner":"` + wallet(1) + `"}}}`,
		"no owner":           `{"data":{"v1":{"tokenId":1,"owner":""}}}`,
		"the zero address":   `{"data":{"v1":{"tokenId":1,"owner":"` + wallet(0) + `"}}}`,
		"endless":            `{"data":{` + strings.Repeat(" ", maxAnswer),
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
		_, err := (&Identity{URL: srv.URL, HTTP: http.DefaultClient}).Owners(t.Context(), []uint64{1})
		assert.Error(t, err, name)
		srv.Close()
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newStore(t *testing.T) *links.Store { t.Helper(); s, _ := newStoreAndClock(t); return s }

// newStoreAndClock is a store, and what has it be later for its stopped vehicles.
func newStoreAndClock(t *testing.T) (*links.Store, func(time.Duration)) {
	t.Helper()
	db := pgtest.URL(t)
	s, err := links.Open(t.Context(), db, links.Limits{PerNode: 1000, Total: 1000})
	require.NoError(t, err)
	t.Cleanup(s.Close)
	require.NoError(t, s.StartFeed(t.Context(), 0))
	c, err := pgx.Connect(t.Context(), db)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return s, func(d time.Duration) {
		_, err := c.Exec(t.Context(), `UPDATE links SET sold_at = sold_at - $1::interval, back_since = back_since - $1::interval, back_last = back_last - $1::interval`, d)
		require.NoError(t, err)
	}
}

func connect(t *testing.T, s *links.Store, token uint64, owner string) links.Link {
	t.Helper()
	l, _, err := s.Connect(t.Context(), links.Link{TokenID: token, VehicleDID: did("car" + letters(token)), NodeID: "a", Controller: did("fleet"), Owner: owner})
	require.NoError(t, err)
	return l
}

func letters(n uint64) string {
	return strings.Map(func(r rune) rune { return r - '0' + 'a' }, fmt.Sprintf("%04d", n))
}

func states(t *testing.T, s *links.Store) map[uint64]string {
	t.Helper()
	all, err := s.All(t.Context())
	require.NoError(t, err)
	out := map[uint64]string{}
	for _, l := range all {
		out[l.TokenID] = strings.TrimSuffix(string(l.State)+" "+l.Reason, " ")
	}
	return out
}

func TestOwnerPass(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	i := &Identity{URL: w.Identity.URL, HTTP: http.DefaultClient}
	for n := uint64(1); n <= 250; n++ {
		connect(t, s, n, wallet(1))
		w.SetOwner(n, wallet(1))
	}
	require.NoError(t, OwnerPass(t.Context(), s, i))
	assert.Equal(t, 3+1, w.Queries(), "100 vehicles a request, and the newest")
	for n, st := range states(t, s) {
		require.Equal(t, "linked", st, n)
	}
	w.SetOwner(7, wallet(2))
	w.SetOwner(8, "")
	w.Down("identity", true)
	require.Error(t, OwnerPass(t.Context(), s, i))
	assert.Equal(t, "linked", states(t, s)[7], "a failed request marks nothing")
	w.Down("identity", false)
	require.NoError(t, OwnerPass(t.Context(), s, i))
	got := states(t, s)
	assert.Equal(t, "stopped owner-changed", got[7])
	assert.Equal(t, "stopped owner-changed", got[8])
	assert.Equal(t, "linked", got[9])
}

// identity-api lost its vehicles, all or most: that says nothing about any of them.
func TestOwnerPass_IdentityLostThem(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	i := &Identity{URL: w.Identity.URL, HTTP: http.DefaultClient}
	for n := uint64(1); n <= 21; n++ {
		connect(t, s, n, wallet(1))
	}
	w.SetOwner(1, wallet(2))
	for n := uint64(2); n <= 10; n++ {
		w.SetOwner(n, wallet(1))
	}
	before, _, err := s.Checks(t.Context())
	require.NoError(t, err)
	require.ErrorContains(t, OwnerPass(t.Context(), s, i), "of 21 vehicles identity-api knows nothing of 11 and another owner of 1;")
	got := states(t, s)
	assert.Equal(t, "linked", got[1], "nor the one it names another owner of")
	assert.Equal(t, "linked", got[21])
	c, _, err := s.Checks(t.Context())
	require.NoError(t, err)
	assert.Greater(t, c.OwnerAge, before.OwnerAge, "no complete pass: after an hour nothing is sent")
	// Fewer than half: those were burned.
	for n := uint64(11); n <= 15; n++ {
		w.SetOwner(n, wallet(1))
	}
	require.NoError(t, OwnerPass(t.Context(), s, i))
	assert.Equal(t, "stopped owner-changed", states(t, s)[21])
}

// It lost most of them, and answers for only half of them besides. The others say
// nothing of how many it lost.
func TestOwnerPass_IdentityLostThemAndFails(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	const n = 2 * ownersAtOnce
	for token := uint64(1); token <= n; token++ {
		connect(t, s, token, wallet(1))
		if token%20 == 0 {
			w.SetOwner(token, wallet(1))
		}
	}
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if asked++; asked == 2 { // after the newest
			rw.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Identity.Config.Handler.ServeHTTP(rw, r)
	}))
	defer srv.Close()
	require.ErrorContains(t, OwnerPass(t.Context(), s, &Identity{URL: srv.URL, HTTP: http.DefaultClient}), "of 100 vehicles identity-api knows nothing of 95 ")
	require.Equal(t, 3, asked)
	for token, st := range states(t, s) {
		assert.Equal(t, "linked", st, token)
	}
}

// The new owner connected while the pass was asking about the old one.
func TestOwnerPass_NewOwnerTakesOver(t *testing.T) {
	s := newStore(t)
	connect(t, s, 1, wallet(1))
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		connect(t, s, 1, wallet(2))
		_, _ = io.WriteString(rw, `{"data":{"v1":{"tokenId":1,"owner":"`+wallet(2)+`"}}}`)
	}))
	defer srv.Close()
	require.NoError(t, OwnerPass(t.Context(), s, &Identity{URL: srv.URL, HTTP: http.DefaultClient}))
	assert.Equal(t, "linked", states(t, s)[1])
}

func TestGiven(t *testing.T) {
	w := worldtest.New(t)
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	g := &Grants{OrgHost: w.OrgHost.URL, HTTP: http.DefaultClient, Token: func(context.Context) (string, error) { return "tok", nil }, Key: key}
	car, me, other := did("car"), did("me"), did("other")
	given := func() bool {
		t.Helper()
		ok, err := g.Given(t.Context(), me, car)
		require.NoError(t, err)
		return ok
	}
	assert.False(t, given(), "no grant")
	w.SetGrants(car, worldtest.Grant(me, car))
	assert.True(t, given())
	assert.Equal(t, url.Values{"vehicle": {car}, "assigner": {me}}, w.OrgHostAsked(), "strangers' are not asked for")

	// The request proves the relay, for this host and this path.
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header = w.OrgHostHeaders()
	assert.Equal(t, "DPoP tok", r.Header.Get("Authorization"))
	_, err = dpop.NewVerifier().Verify(r.Header.Get("DPoP"), http.MethodGet, w.OrgHost.URL+"/me/delegations", "tok")
	assert.NoError(t, err)

	change := func(f func(e map[string]any)) map[string]any { e := worldtest.Grant(me, car); f(e); return e }
	coverage := func(k string, v any) map[string]any {
		return change(func(e map[string]any) { e["coverage"].(map[string]any)[k] = v })
	}
	for name, e := range map[string]map[string]any{
		"somebody else's": worldtest.Grant(other, car),
		"in somebody else's name": change(func(e map[string]any) { // written in the other's repository
			uri := worldtest.Grant(other, car)["uri"]
			e["uri"], e["coverage"].(map[string]any)["chain"] = uri, []any{uri}
		}),
		"another assigner":         change(func(e map[string]any) { e["record"] = map[string]any{"assigner": other} }),
		"refused, by a stranger":   change(func(e map[string]any) { e["refused"] = "not_controller"; delete(e, "coverage") }),
		"refused, and yet a cover": change(func(e map[string]any) { e["refused"] = "x" }),
		"revoked":                  change(func(e map[string]any) { e["tombstone"] = map[string]any{"at": "2026-01-01T00:00:00Z"} }),
		"another vehicle":          coverage("vehicle", did("van")),
		"passed on by somebody":    coverage("chain", []string{"at://" + me + "/network.dimo.delegation/g1", "at://" + other + "/network.dimo.delegation/x"}),
		"a chain that isn't it":    coverage("chain", []string{"at://" + other + "/network.dimo.delegation/x"}),
		"read only":                coverage("live", []string{"telemetry:read"}),
		"suspended by a custody": change(func(e map[string]any) {
			c := e["coverage"].(map[string]any)
			c["suspended"] = c["live"]
			delete(c, "live")
		}),
		"history only": change(func(e map[string]any) {
			c := e["coverage"].(map[string]any)
			delete(c, "live")
			c["historical"] = map[string]any{"telemetry:write": []any{}}
		}),
		"a role, not a delegation": change(func(e map[string]any) { e["uri"] = "at://" + me + "/network.dimo.role/g1" }),
		"no uri":                   change(func(e map[string]any) { delete(e, "uri") }),
	} {
		w.SetGrants(car, e)
		assert.False(t, given(), name)
		// It doesn't hide a good one either.
		w.SetGrants(car, e, worldtest.Grant(me, car))
		assert.True(t, given(), name)
	}
	ok, err := g.Given(t.Context(), "", car)
	assert.NoError(t, err)
	assert.False(t, ok)

	w.Down("orghost", true)
	_, err = g.Given(t.Context(), me, car)
	assert.Error(t, err)
	for _, body := range []string{``, `[]`, `{}`, `{"delegations":null}`, `{"delegations":[{"uri":"x"}`, `{"delegations":{}}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
		g.OrgHost = srv.URL
		_, err := g.Given(t.Context(), me, car)
		assert.Error(t, err, body)
		srv.Close()
	}
	// An org host that never answers holds the request for its time, no longer.
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block }))
	defer srv.Close()
	defer close(block)
	g.OrgHost = srv.URL
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	_, err = g.Given(ctx, me, car)
	assert.ErrorIs(t, err, context.DeadlineExceeded)
}

// identity-api reads the chain again from the start, for some hours, while cars are
// sold: it knows nothing of a car at first, then its owners one after the other. In
// the end those that were sold are stopped, and the others go on, by themselves
// where enough are left to compare with. At no time does the connection of a car
// that was stopped after its sale come back: nothing of the buyer's reaches the
// seller's node.
func TestOwnerPass_IdentityReadsAgain(t *testing.T) {
	undone, left := 0, 0
	for seed := range uint64(20) {
		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
			r := rand.New(rand.NewPCG(seed, 1))
			w := worldtest.New(t)
			s, later := newStoreAndClock(t)
			i := &Identity{URL: w.Identity.URL, HTTP: http.DefaultClient}
			cars := 12 + r.IntN(80)
			owners := make([][]string, cars) // each car's, in order
			var chain []int                  // whose next owner comes, from the first block on
			happens := func(car int, owner string) {
				owners[car] = append(owners[car], owner)
				chain = append(chain, car)
			}
			for c := range cars {
				happens(c, wallet(1+r.IntN(40)))
			}
			for range cars {
				if r.IntN(2) == 0 {
					happens(r.IntN(cars), wallet(1+r.IntN(40)))
				}
			}
			now := func(c int) string { return owners[c][len(owners[c])-1] }
			for c := range cars {
				connect(t, s, uint64(c+1), now(c))
				w.SetOwner(uint64(c+1), now(c))
			}
			sold := map[int]bool{} // since its connection began
			sell := func() {
				if c := r.IntN(cars); !sold[c] {
					sold[c] = true
					happens(c, wallet(100+c))
				}
			}
			pass := func() { later(10 * time.Minute); _ = OwnerPass(t.Context(), s, i) } // it may well be in doubt
			for range r.IntN(5) {
				sell()
				c := chain[len(chain)-1]
				w.SetOwner(uint64(c+1), now(c))
				pass()
			}
			stopped := map[uint64]bool{}
			check := func() {
				t.Helper()
				for token, state := range states(t, s) {
					if c := int(token - 1); sold[c] && state != "linked" {
						stopped[token] = true
					}
					require.False(t, stopped[token] && state == "linked", "car %d came back to who sold it", token)
				}
			}
			check()

			at := make([]int, cars)
			for c := range cars {
				w.SetOwner(uint64(c+1), "")
			}
			for from := 0; from < len(chain); {
				for range 1 + r.IntN(len(chain)/12+1) {
					if from < len(chain) {
						c := chain[from]
						w.SetOwner(uint64(c+1), owners[c][at[c]])
						at[c]++
						from++
					}
				}
				if r.IntN(4) == 0 {
					sell()
				}
				if r.IntN(10) == 0 {
					later(2 * time.Hour) // the relay was down
				}
				pass()
				check()
			}
			linked := 0
			for range 9 {
				pass()
				check()
			}
			for _, state := range states(t, s) {
				if state == "linked" {
					linked++
				}
			}
			for token, state := range states(t, s) {
				switch {
				case sold[int(token-1)]:
					assert.Equal(t, "stopped owner-changed", state, "car %d of %d", token, cars)
				case linked >= enoughToCompare:
					assert.Equal(t, "linked", state, "car %d of %d", token, cars)
				}
			}
			if linked >= enoughToCompare {
				undone++
			} else {
				left++
			}
		})
	}
	t.Logf("all came back %d times, too few to compare with %d times", undone, left)
	assert.Positive(t, undone)
}

// When a stop is undone, and when not: in the middle of an hour of checks that all
// name the old owner again, something else happens.
func TestOwnerPass_ComesBack(t *testing.T) {
	type rig struct {
		w     *worldtest.World
		i     *Identity
		s     *links.Store
		later func(time.Duration)
		pass  func() // the next one, ten minutes after the last
	}
	const car, cars = 1, 1 + enoughToCompare
	for name, c := range map[string]struct {
		meanwhile func(r rig)
		back      bool
	}{
		"nothing":           {func(rig) {}, true},
		"a check came late": {func(r rig) { r.later(5 * time.Minute) }, true},
		"once the buyer":    {func(r rig) { r.w.SetOwner(car, wallet(50)); r.pass(); r.w.SetOwner(car, wallet(1)) }, false},
		"once nobody":       {func(r rig) { r.w.SetOwner(car, ""); r.pass(); r.w.SetOwner(car, wallet(1)) }, false},
		"another car changed": {func(r rig) {
			r.w.SetOwner(2, wallet(3))
			r.pass()
			r.w.SetOwner(2, wallet(2))
			connect(t, r.s, 2, wallet(2))
		}, false},
		"a check failed":            {func(r rig) { r.w.Down("identity", true); r.pass(); r.w.Down("identity", false) }, false},
		"no check for two hours":    {func(r rig) { r.later(2 * time.Hour) }, false},
		"no check for half an hour": {func(r rig) { r.later(30 * time.Minute) }, false},
		"a check was cut short": {func(r rig) {
			ctx, cancel := context.WithCancel(t.Context())
			cut := &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
				cancel()
				return nil, req.Context().Err()
			})}
			require.ErrorIs(t, OwnerPass(ctx, r.s, &Identity{URL: r.i.URL, HTTP: cut}), context.Canceled)
		}, false},
		"most others are not as they were": {func(r rig) {
			for n := uint64(2); n <= cars; n++ {
				r.w.SetOwner(n, wallet(60+int(n)))
			}
			for range 9 {
				r.pass()
			}
		}, false},
		"what is newest isn't known": {func(r rig) { r.w.Down("newest", true) }, false},
		"three days": {func(r rig) {
			r.w.Down("newest", true) // so it isn't back before
			for range 72 * 6 {
				r.pass()
			}
			r.w.Down("newest", false)
			for range 7 {
				r.pass()
			}
		}, false},
		"it knows no vehicle as new": {func(r rig) { r.w.SetOwner(900, "") }, false},
		"too few others": {func(r rig) {
			_, err := r.s.Delete(t.Context(), 2, did("fleet"), "")
			require.NoError(t, err)
		}, false},
		"deleted": {func(r rig) { require.NoError(t, r.s.StopDeleted(t.Context(), did("car"+letters(car)))) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			w := worldtest.New(t)
			s, later := newStoreAndClock(t)
			i := &Identity{URL: w.Identity.URL, HTTP: http.DefaultClient}
			for n := uint64(1); n <= cars; n++ {
				connect(t, s, n, wallet(int(n)))
				w.SetOwner(n, wallet(int(n)))
			}
			w.SetOwner(900, wallet(9))
			link := func() links.Link {
				all, err := s.All(t.Context())
				require.NoError(t, err)
				return all[slices.IndexFunc(all, func(l links.Link) bool { return l.TokenID == car })]
			}
			before := link()
			w.SetOwner(car, wallet(50))
			require.NoError(t, OwnerPass(t.Context(), s, i))
			require.Equal(t, links.Stopped, link().State)
			w.SetOwner(car, wallet(1))
			r := rig{w, i, s, later, func() { later(10 * time.Minute); _ = OwnerPass(t.Context(), s, i) }}
			// The first says that it changed again, and the next is where the hour begins.
			for range 1 + 4 {
				r.pass()
				require.Equal(t, links.Stopped, link().State)
			}
			c.meanwhile(r)
			for range 2 {
				r.pass()
				assert.Equal(t, links.Stopped, link().State, "not before the hour is over")
			}
			between := time.Now()
			r.pass()
			got := link()
			require.Equal(t, c.back, got.State == links.Linked, "%s %s", got.State, got.Reason)
			if c.back {
				assert.True(t, got.Since().After(before.Since()))
				assert.WithinRange(t, got.Since(), between.Add(-time.Second), time.Now().Add(time.Second), "nothing of the time between is sent")
			}
		})
	}
}

// While only a part of the vehicles can be asked for, no stop is undone.
func TestOwnerPass_NotBackByHalfAnAnswer(t *testing.T) {
	w := worldtest.New(t)
	s, later := newStoreAndClock(t)
	for token := uint64(1); token <= 2*ownersAtOnce; token++ {
		connect(t, s, token, wallet(1))
		w.SetOwner(token, wallet(1))
	}
	half := false
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if half && strings.Contains(string(body), "tokenId: 150)") {
			rw.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		w.Identity.Config.Handler.ServeHTTP(rw, r)
	}))
	defer srv.Close()
	i := &Identity{URL: srv.URL, HTTP: http.DefaultClient}
	w.SetOwner(1, wallet(2))
	require.NoError(t, OwnerPass(t.Context(), s, i))
	w.SetOwner(1, wallet(1))
	half = true
	for range 9 {
		require.Error(t, OwnerPass(t.Context(), s, i))
		later(10 * time.Minute)
	}
	assert.Equal(t, "stopped owner-changed", states(t, s)[1])
}

// A fleet moves all of its cars to another wallet. That stops them, and nobody
// else's.
func TestOwnerPass_FleetChangesWallet(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	i := &Identity{URL: w.Identity.URL, HTTP: http.DefaultClient}
	for n := uint64(1); n <= 50; n++ {
		owner := wallet(1)
		if n > 40 {
			owner = wallet(int(n))
		}
		connect(t, s, n, owner)
		if n <= 40 {
			owner = wallet(2)
		}
		w.SetOwner(n, owner)
	}
	require.NoError(t, OwnerPass(t.Context(), s, i))
	got := states(t, s)
	assert.Equal(t, "stopped owner-changed", got[40])
	assert.Equal(t, "linked", got[41])
}

// Who sold a car connects it again while identity-api still names them.
func TestOwnerNow(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	i := &Identity{URL: w.Identity.URL, HTTP: http.DefaultClient}
	owner := func(token uint64) (string, error) { return i.OwnerNow(t.Context(), s, token) }
	w.SetOwner(500, wallet(1))
	got, err := owner(500)
	require.NoError(t, err)
	assert.Equal(t, wallet(1), got, "nothing is connected yet")
	got, err = owner(501)
	require.NoError(t, err)
	assert.Empty(t, got)

	for n := uint64(1); n <= 150; n++ {
		connect(t, s, n, wallet(1))
	}
	_, err = owner(500)
	require.ErrorContains(t, err, "knows nothing of 99 of 99")
	for n := uint64(1); n <= 150; n++ {
		w.SetOwner(n, wallet(2))
	}
	got, err = owner(500)
	require.NoError(t, err, "a fleet's new wallet connects them again")
	assert.Equal(t, wallet(1), got)
	got, err = owner(7)
	require.NoError(t, err)
	assert.Equal(t, wallet(2), got)
}
