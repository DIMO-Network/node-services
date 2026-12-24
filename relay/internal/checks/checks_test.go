package checks

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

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

func newStore(t *testing.T) *links.Store {
	t.Helper()
	s, err := links.Open(t.Context(), pgtest.URL(t), links.Limits{PerNode: 1000, Total: 1000})
	require.NoError(t, err)
	t.Cleanup(s.Close)
	require.NoError(t, s.StartFeed(t.Context(), 0))
	return s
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
	assert.Equal(t, 3, w.Queries(), "100 vehicles a request")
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
		if asked++; asked == 1 {
			rw.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Identity.Config.Handler.ServeHTTP(rw, r)
	}))
	defer srv.Close()
	require.ErrorContains(t, OwnerPass(t.Context(), s, &Identity{URL: srv.URL, HTTP: http.DefaultClient}), "of 100 vehicles identity-api knows nothing of 95 ")
	require.Equal(t, 2, asked)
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

// identity-api reads the chain again from the start, while cars are sold: it knows
// nothing of a car at first, then its owners one after the other. In the end
// everybody's car is as if it had not: those sold are stopped, and the others go
// on.
func TestOwnerPass_IdentityReadsAgain(t *testing.T) {
	for seed := range uint64(12) {
		r := rand.New(rand.NewPCG(seed, 1))
		w, s := worldtest.New(t), newStore(t)
		i := &Identity{URL: w.Identity.URL, HTTP: http.DefaultClient}
		cars := 12 + r.IntN(80)
		owners := make([][]string, cars) // each car's, in order
		type event struct {
			car  int
			then string // its owner then; "" is that it wasn't minted
		}
		var chain []event
		happens := func(car int, owner string) {
			owners[car] = append(owners[car], owner)
			chain = append(chain, event{car, owner})
		}
		for c := range cars {
			for range 1 + r.IntN(3) {
				happens(c, wallet(1+r.IntN(40)))
			}
			connect(t, s, uint64(c+1), owners[c][len(owners[c])-1])
			w.SetOwner(uint64(c+1), owners[c][len(owners[c])-1])
		}
		r.Shuffle(len(chain), func(a, b int) {
			if chain[a].car != chain[b].car {
				chain[a], chain[b] = chain[b], chain[a]
			}
		})
		// One car's own events stay in order.
		at := map[int]int{}
		for n := range chain {
			c := chain[n].car
			chain[n].then = owners[c][at[c]]
			at[c]++
		}
		require.NoError(t, OwnerPass(t.Context(), s, i))

		sold := map[int]bool{}
		for c := range cars {
			w.SetOwner(uint64(c+1), "")
		}
		for from := 0; from < len(chain); {
			for range 1 + r.IntN(len(chain)/6+1) {
				if from < len(chain) {
					w.SetOwner(uint64(chain[from].car+1), chain[from].then)
					from++
				}
			}
			if c := r.IntN(cars); r.IntN(3) == 0 && !sold[c] { // sold meanwhile: at the end of the chain
				sold[c] = true
				happens(c, wallet(100+c))
			}
			_ = OwnerPass(t.Context(), s, i) // it may well say that it is in doubt
		}
		for range 2 {
			require.NoError(t, OwnerPass(t.Context(), s, i), seed)
		}
		for token, state := range states(t, s) {
			want := "linked"
			if sold[int(token-1)] {
				want = "stopped owner-changed"
			}
			assert.Equal(t, want, state, "seed %d, car %d of %d", seed, token, cars)
		}
	}
}

// A car that is stopped and comes back sends nothing of the time between.
func TestOwnerPass_ComesBack(t *testing.T) {
	w, s := worldtest.New(t), newStore(t)
	i := &Identity{URL: w.Identity.URL, HTTP: http.DefaultClient}
	before := connect(t, s, 1, wallet(1))
	w.SetOwner(1, wallet(2))
	require.NoError(t, OwnerPass(t.Context(), s, i))
	require.Equal(t, "stopped owner-changed", states(t, s)[1])
	between := time.Now()
	w.SetOwner(1, wallet(1))
	require.NoError(t, OwnerPass(t.Context(), s, i))
	all, err := s.All(t.Context())
	require.NoError(t, err)
	assert.Equal(t, links.Linked, all[0].State)
	assert.True(t, all[0].Since().After(before.Since()))
	assert.WithinRange(t, all[0].Since(), between.Add(-time.Second), time.Now().Add(time.Second))
	// One that was deleted meanwhile doesn't.
	w.SetOwner(1, wallet(2))
	require.NoError(t, OwnerPass(t.Context(), s, i))
	require.NoError(t, s.StopDeleted(t.Context(), all[0].VehicleDID))
	w.SetOwner(1, wallet(1))
	require.NoError(t, OwnerPass(t.Context(), s, i))
	assert.Equal(t, "stopped vehicle-deleted", states(t, s)[1])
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
