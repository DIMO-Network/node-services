package orghost

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
)

// haltedStore halts one read of the history of key, until it may go on.
type haltedStore struct {
	store.Store
	key         string
	halt        atomic.Bool
	halted, may chan struct{}
	late        atomic.Int64 // reads that began after the time was over
	openings    atomic.Int64
}

func (s *haltedStore) KeyCommits(ctx context.Context, org, collection, rkey string) ([]repo.Committed, error) {
	s.begin(ctx)
	if collection == delegation.CollectionVehicleControl {
		s.openings.Add(1)
	}
	if rkey == s.key && s.halt.CompareAndSwap(true, false) {
		s.halted <- struct{}{}
		<-s.may
	}
	return s.Store.KeyCommits(ctx, org, collection, rkey)
}

func (s *haltedStore) GrantsUnder(ctx context.Context, q store.GrantQuery) ([]store.Stored, error) {
	s.begin(ctx)
	return s.Store.GrantsUnder(ctx, q)
}

func (s *haltedStore) Roles(ctx context.Context, org, member string) ([]store.Stored, error) {
	s.begin(ctx)
	return s.Store.Roles(ctx, org, member)
}

func (s *haltedStore) begin(ctx context.Context) {
	if ctx.Err() != nil {
		s.late.Add(1)
	}
}

// costlyHost has a vehicle whose owner gave clerk and porter more roles than an ordinary
// question reads, and app a grant.
func costlyHost(t *testing.T, opts ...func(*Options)) (*limitedHost, *haltedStore, func(token, caller string, background ...bool) (int, string)) {
	t.Helper()
	pg := stores(t)["postgres"]
	if pg == nil {
		t.Skip("no " + store.TestDatabaseURLEnv)
	}
	f := newFlood(t, pg, "first", "owner")
	f.grant("owner", "app", "app", delegation.Record{Abilities: []string{"telemetry:read"}})
	f.grant("owner", "partner", "partner", delegation.Record{Abilities: []string{"telemetry:read"}, Redelegate: passesOn(1, false)})
	for _, who := range []string{"clerk", "porter"} {
		for i := range 2 * ordinaryStatements {
			role := roleRecord(f.prefix+"owner", f.prefix+who, delegation.Covers{Inherit: true}, "telemetry:write")
			f.put("owner", delegation.CollectionRole, fmt.Sprint(who, i), policy(t, &role))
		}
	}
	halted := &haltedStore{Store: pg, key: fmt.Sprint("clerk", 2*ordinaryStatements-1), halted: make(chan struct{}), may: make(chan struct{})}
	var buf lockedBuffer
	h := newLimitedHost(t, &buf, append([]func(*Options){func(o *Options) { o.Repo.Store, o.turnWait = halted, 200*time.Millisecond }}, opts...)...)
	h.clock = day(9)
	state, err := f.s.resolver.Control.Control(t.Context(), f.car)
	require.NoError(t, err)
	h.directory.states = map[string]*control.State{f.car: state}
	return h, halted, func(token, caller string, background ...bool) (int, string) {
		return h.raw(http.MethodPost, "/authorize", token, fmt.Sprintf(`{"anyGrant":true,"caller":%q,"vehicle":%q,"abilities":["telemetry:read"],"background":%t}`, f.prefix+caller, f.car, len(background) > 0))
	}
}

// Of an asker's costly questions one is answered at a time. Its ordinary ones go on
// beside that, and so does everybody else.
func TestAuthorize_OneCostlyQuestionForEachAsker(t *testing.T) {
	for name, c := range map[string]struct {
		token  func(h *limitedHost) string
		status int
		code   string
	}{
		"a node":        {func(h *limitedHost) string { return h.node("n1", din1DID) }, http.StatusServiceUnavailable, `"code":"busy"`},
		"an own issuer": {(*limitedHost).static, http.StatusInternalServerError, `"internal error"`},
	} {
		t.Run(name, func(t *testing.T) {
			h, st, ask := costlyHost(t)
			st.halt.Store(true)
			var wg sync.WaitGroup
			wg.Go(func() {
				status, body := ask(c.token(h), "clerk")
				assert.Equal(t, http.StatusForbidden, status, body)
			})
			<-st.halted
			status, body := ask(c.token(h), "clerk")
			assert.Equal(t, c.status, status, body)
			assert.Contains(t, body, c.code)
			status, body = ask(c.token(h), "app")
			assert.Equal(t, http.StatusOK, status, "an ordinary question: %s", body)
			status, body = ask(h.node("n2", "did:dimo:din2"), "clerk")
			assert.Equal(t, http.StatusForbidden, status, "another asker: %s", body)
			if name == "an own issuer" {
				status, body = ask(c.token(h), "porter")
				assert.Equal(t, http.StatusForbidden, status, "about another caller: %s", body)
				status, body = ask(c.token(h), "clerk", true)
				assert.Equal(t, http.StatusForbidden, status, "in the background: %s", body)
			}
			close(st.may)
			wg.Wait()
			status, body = ask(c.token(h), "clerk")
			assert.Equal(t, http.StatusForbidden, status, "the turn is free again: %s", body)
		})
	}
}

// One that waits for the costly turn has given its ordinary one back, so its asker's
// ordinary questions go on. When more of them wait they keep the turns they have, and
// hold up their asker and nobody else.
func TestAuthorize_WaitingForTheCostlyTurn(t *testing.T) {
	const wait = 3 * time.Second
	h, st, ask := costlyHost(t, func(o *Options) {
		o.turnWait, o.questionTime, o.AuthorizeConcurrency = wait, time.Minute, 1
	})
	token, other := h.node("n1", din1DID), h.node("n2", "did:dimo:din2")
	st.halt.Store(true)
	var wg sync.WaitGroup
	wg.Go(func() {
		status, body := ask(token, "clerk")
		assert.Equal(t, http.StatusForbidden, status, body)
	})
	<-st.halted
	costly := func(n int) {
		for range n {
			wg.Go(func() {
				status, body := ask(token, "porter")
				assert.Equal(t, http.StatusServiceUnavailable, status, body)
			})
		}
	}
	ordinary := func(token string) time.Duration {
		time.Sleep(wait / 30)
		began := time.Now()
		status, body := ask(token, "app")
		assert.Equal(t, http.StatusOK, status, body)
		return time.Since(began)
	}
	costly(costlyWaiting)
	for began := time.Now(); time.Since(began) < wait/3; {
		require.Less(t, ordinary(token), wait/2, "while they wait")
	}
	costly(1)
	var held atomic.Bool
	wg.Go(func() {
		for !held.Load() && !t.Failed() {
			assert.Less(t, ordinary(other), wait/2, "another node's")
		}
	})
	assert.Eventually(t, func() bool {
		began := time.Now()
		ask(token, "app")
		return time.Since(began) > wait/2
	}, 2*wait, time.Millisecond, "the fourth keeps its turn")
	held.Store(true)
	wg.Go(func() { time.Sleep(wait); close(st.may) })
	wg.Wait()
}

// An own issuer asks for everybody. When there is no memory for a question it hears that
// there is no answer to that one, and not that the host is busy.
func TestAuthorize_NoMemoryForAnOwnIssuer(t *testing.T) {
	h, _, ask := costlyHost(t, func(o *Options) {
		m := newMemories()
		m.authorize = &store.Memory{All: 200 << 10, Large: 100 << 10, Each: 200 << 10}
		o.memories = &m
	})
	status, body := ask(h.static(), "clerk")
	assert.Equal(t, http.StatusInternalServerError, status, body)
	assert.Contains(t, body, "internal error")
	status, body = ask(h.node("n1", din1DID), "clerk")
	assert.Equal(t, http.StatusServiceUnavailable, status, body)
	assert.Contains(t, body, `"code":"busy"`)
	status, body = ask(h.static(), "app")
	assert.Equal(t, http.StatusOK, status, body)
}

// When the time for a question is over there is no answer, and never a refusal. It
// isn't looked for in another place either, and nothing of it is remembered.
func TestAuthorize_TimeIsOver(t *testing.T) {
	const enough = 10 * time.Second
	h, st, ask := costlyHost(t, func(o *Options) { o.questionTime = time.Second })
	for _, token := range []string{h.static(), h.node("n1", din1DID)} {
		st.halt.Store(true)
		go func() { <-st.halted; time.Sleep(1100 * time.Millisecond); st.may <- struct{}{} }()
		began := time.Now()
		status, body := ask(token, "clerk")
		assert.Equal(t, http.StatusInternalServerError, status, body)
		assert.Contains(t, body, "internal error")
		assert.Less(t, time.Since(began), enough)
		assert.LessOrEqual(t, st.late.Swap(0), int64(1), "nothing is begun anew")
		status, body = ask(token, "clerk")
		assert.Equal(t, http.StatusForbidden, status, body)
	}
	// Also while a statement waits.
	f := newFlood(t, st.Store, "owner")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err := f.s.answer(ctx, AuthorizeRequest{AnyGrant: true, Caller: f.prefix + "nobody", Vehicle: f.car, Abilities: []string{"telemetry:read"}}, f.at)
	assert.ErrorIs(t, err, store.ErrTooMany)
	assert.ErrorIs(t, err, ErrResolve)
}

// However many grants start from it, a controller's opening is read once.
func TestAuthorize_OpeningsAreReadOnce(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "first", "owner")
			abilities := []string{"telemetry:read", "events:read", "location:approximate", "location:precise"}
			for i := range abilities {
				f.grant("owner", "app", fmt.Sprint("app", i), delegation.Record{Abilities: abilities[:i+1]})
				f.grant("owner", "app", fmt.Sprint("zapp", i), delegation.Record{Abilities: abilities[:len(abilities)-i]})
			}
			counted := &haltedStore{Store: st}
			f.s.repo.Store, f.s.resolver.Store = counted, counted
			reads := func(abilities ...string) int64 {
				counted.openings.Store(0)
				require.Equal(t, "yes", f.says(AuthorizeRequest{AnyGrant: true, Caller: "app", Abilities: abilities}))
				return counted.openings.Load()
			}
			one := reads(abilities[0])
			assert.Positive(t, one)
			assert.Equal(t, one, reads(abilities...), "after grants that give less")
		})
	}
}

// What large but ordinary fleets ask is far below what makes a question a costly one:
// staff with ten roles, chains of three orgs in which members wrote the grants, bookings
// to come that hold the vehicle, and the app of somebody who sold it.
func TestAuthorize_OrdinaryQuestions(t *testing.T) {
	pg := stores(t)["postgres"]
	if pg == nil {
		t.Skip("no " + store.TestDatabaseURLEnv)
	}
	const read, unlock = "telemetry:read", "command:unlock"
	both := []string{read, unlock}
	f := newFlood(t, pg, "first", "second", "owner")
	f.s.resolver.most = 0
	fleet := delegation.Covers{Tag: f.tagged("owner", "fleet", "m")}
	roles := func(org, who string, n int) {
		for i := range n {
			covers := delegation.Covers{Tag: f.tagged(org, fmt.Sprint(who, i), fmt.Sprint(who, i))}
			if i == n-1 {
				covers = delegation.Covers{Inherit: true}
			}
			role := roleRecord(f.prefix+org, f.prefix+who, covers, read, unlock, "delegation:create", "delegation:manage")
			f.put(org, delegation.CollectionRole, fmt.Sprint(who, i), policy(t, &role))
		}
	}
	for _, org := range []string{"owner", "platform", "agency"} {
		roles(org, "author", 3)
		roles(org, org+"-staff", 10)
	}
	roles("first", "first-staff", 10)
	f.grant("first", "old-app", "old", delegation.Record{Abilities: []string{read}})
	f.by = f.prefix + "author"
	f.grant("owner", "app", "app", delegation.Record{Abilities: both, Covers: fleet})
	platform := f.grant("owner", "platform", "platform", delegation.Record{Abilities: both, Covers: fleet, Redelegate: passesOn(3, true)})
	agency := f.grant("platform", "agency", "agency", delegation.Record{Abilities: both, Basis: []string{platform}, Covers: delegation.Covers{Inherit: true}, Redelegate: passesOn(2, true)})
	for i := range 6 {
		f.grant("agency", fmt.Sprint("renter", i), fmt.Sprint("booking", i), delegation.Record{
			Abilities: both, Basis: []string{agency}, Exclusive: []string{unlock}, NarrowToCustody: true, Validity: delegation.Window{From: tp(day(9 + i))},
		})
	}
	f.by = ""
	most := 0
	for _, who := range []string{"owner", "owner-staff", "app", "platform", "platform-staff", "agency", "agency-staff", "renter0", "renter5", "old-app", "first-staff", "nobody"} {
		for _, abilities := range [][]string{{read}, both, append(both, "location:precise")} {
			budget, pace := requestBudget, store.Pace{Statements: ordinaryStatements, Bytes: ordinaryBytes, Turn: func() error { return nil }}
			ctx := store.WithBudget(t.Context(), &budget)
			store.SetPace(ctx, &pace)
			_, _, err := f.s.answer(ctx, AuthorizeRequest{AnyGrant: true, Caller: f.prefix + who, Vehicle: f.car, Abilities: abilities}, f.at)
			statements, bytes := pace.Made()
			t.Logf("%s, %d abilities: %d statements, %d KiB, %v", who, len(abilities), statements, bytes>>10, err)
			assert.Less(t, statements, ordinaryStatements/2, who)
			assert.Less(t, bytes, ordinaryBytes/2, who)
			most = max(most, statements)
		}
	}
	assert.Greater(t, most, 30)
}

// When it is the directory that is slow, the log says so.
func TestAuthorize_TimeIsOverForTheDirectory(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(slow.Close)
	var log lockedBuffer
	h := newLimitedHost(t, &log, func(o *Options) {
		o.Repo.Store, o.Control, o.questionTime = store.NewMemoryStore(), client.New(slow.URL), 100*time.Millisecond
	})
	status, body := h.raw(http.MethodPost, authorizePath, h.static(), `{"caller":"did:dimo:somebody","vehicle":"did:dimo:car","abilities":["telemetry:read"]}`)
	assert.Equal(t, http.StatusInternalServerError, status, body)
	assert.NotContains(t, body, "directory")
	said := fmt.Sprint(log.lines(t))
	assert.Contains(t, said, "directory: do request")
	assert.Contains(t, said, slow.URL)
}
