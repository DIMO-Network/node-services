package orghost

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
)

func TestTurns(t *testing.T) {
	ts := newTurns(2, 50*time.Millisecond)
	first, ok := ts.take(t.Context(), "a", nil)
	require.True(t, ok)
	second, ok := ts.take(t.Context(), "a", nil)
	require.True(t, ok)
	other, ok := ts.take(t.Context(), "b", nil)
	require.True(t, ok, "another asker doesn't wait")
	began := time.Now()
	_, ok = ts.take(t.Context(), "a", nil)
	assert.False(t, ok)
	assert.GreaterOrEqual(t, time.Since(began), ts.wait)

	ts.wait = time.Minute
	got := make(chan func())
	go func() { done, _ := ts.take(t.Context(), "a", nil); got <- done }()
	first()
	third := <-got
	second()
	third()
	other()
	assert.Empty(t, ts.askers, "nobody is remembered")
	assert.Zero(t, ts.all)

	// Many at once: never more than each, and all of them get their turn.
	var now, most, answered atomic.Int64
	var wg sync.WaitGroup
	for range 200 {
		wg.Go(func() {
			done, ok := ts.take(t.Context(), "a", nil)
			if !ok {
				return
			}
			defer done()
			if n := now.Add(1); n > most.Load() {
				most.Store(n)
			}
			time.Sleep(time.Millisecond)
			now.Add(-1)
			answered.Add(1)
		})
	}
	wg.Wait()
	assert.EqualValues(t, 200, answered.Load())
	assert.LessOrEqual(t, most.Load(), int64(2))
	assert.Empty(t, ts.askers)

	// However many ask, so many are kept.
	ts.most = 3
	for _, who := range []string{"a", "b", "c"} {
		_, ok := ts.take(t.Context(), who, nil)
		require.True(t, ok)
	}
	_, ok = ts.take(t.Context(), "d", nil)
	assert.False(t, ok)
	assert.Len(t, ts.askers, 3)
	assert.Equal(t, DefaultAuthorizeConcurrency, newTurns(0, 0).each)
	assert.Equal(t, 2*time.Second, newTurns(0, 0).wait)
}

// slowControl answers about slow when it may, and has no answer about broken.
type slowControl struct {
	ControlSource
	slow, broken string
	asked        chan struct{}
	may          chan struct{}
}

func (s *slowControl) Control(ctx context.Context, vehicle string) (*control.State, error) {
	switch vehicle {
	case s.slow:
		s.asked <- struct{}{}
		<-s.may
	case s.broken:
		panic("no such answer")
	}
	return s.ControlSource.Control(ctx, vehicle)
}

// So many of an asker's questions are answered at once, and the next waits. Past that a node
// is told to come back, and an own issuer that there is no answer about this caller, as
// it asks for others too.
func TestAuthorize_AFewAtOnceForEachAsker(t *testing.T) {
	const slow, broken, quick = "did:dimo:slow", "did:dimo:broken", "did:dimo:quick"
	for name, c := range map[string]struct {
		token, others func(h *limitedHost) string
		caller        string // of others
		status        int
		code          string
	}{
		"a node":        {func(h *limitedHost) string { return h.node("n1", din1DID) }, func(h *limitedHost) string { return h.node("n2", "did:dimo:din2") }, renter, http.StatusServiceUnavailable, `"code":"busy"`},
		"an own issuer": {(*limitedHost).static, (*limitedHost).static, "did:dimo:somebody", http.StatusInternalServerError, `"internal error"`},
	} {
		for _, each := range []int{0, 1, 2} {
			t.Run(fmt.Sprint(name, "/", each), func(t *testing.T) {
				atOnce := cmp.Or(each, DefaultAuthorizeConcurrency)
				var buf lockedBuffer
				ctl := &slowControl{slow: slow, broken: broken, asked: make(chan struct{}), may: make(chan struct{})}
				h := newLimitedHost(t, &buf, func(o *Options) {
					ctl.ControlSource, o.Control, o.turnWait, o.AuthorizeConcurrency = o.Control, ctl, 100*time.Millisecond, each
				})
				ask := func(token, caller, vehicle string) (int, string) {
					return h.raw(http.MethodPost, "/authorize", token, `{"caller":"`+caller+`","vehicle":"`+vehicle+`","abilities":["telemetry:read"]}`)
				}
				// One that ends badly gives its turn back too.
				for range 2 * atOnce {
					status, _ := ask(c.token(h), renter, broken)
					require.Equal(t, http.StatusInternalServerError, status)
				}
				var wg sync.WaitGroup
				for range atOnce {
					wg.Go(func() {
						status, body := ask(c.token(h), renter, slow)
						assert.Equal(t, http.StatusForbidden, status, body)
					})
					<-ctl.asked
				}
				status, body := ask(c.token(h), renter, quick)
				assert.Equal(t, c.status, status, body)
				assert.Contains(t, body, c.code)
				status, body = ask(c.others(h), c.caller, quick)
				assert.Equal(t, http.StatusForbidden, status, body)
				status, body = ask(c.token(h), "not a DID", quick)
				assert.Equal(t, http.StatusBadRequest, status, "what is wrong doesn't wait: %s", body)
				close(ctl.may)
				wg.Wait()
				status, body = ask(c.token(h), renter, quick)
				assert.Equal(t, http.StatusForbidden, status, body)
			})
		}
	}
}

// What an own issuer asks because of a reading doesn't hold up what the same caller asks.
func TestAuthorize_BackgroundHasItsOwnTurn(t *testing.T) {
	var buf lockedBuffer
	ctl := &slowControl{slow: "did:dimo:slow", asked: make(chan struct{}), may: make(chan struct{})}
	h := newLimitedHost(t, &buf, func(o *Options) {
		ctl.ControlSource, o.Control, o.turnWait, o.AuthorizeConcurrency = o.Control, ctl, 50*time.Millisecond, 1
	})
	ask := func(vehicle string, background bool) int {
		status, _ := h.raw(http.MethodPost, "/authorize", h.static(), fmt.Sprintf(`{"caller":%q,"vehicle":%q,"abilities":["telemetry:read"],"background":%t}`, renter, vehicle, background))
		return status
	}
	var wg sync.WaitGroup
	wg.Go(func() { ask("did:dimo:slow", true) })
	<-ctl.asked
	assert.Equal(t, http.StatusForbidden, ask("did:dimo:quick", false))
	assert.Equal(t, http.StatusInternalServerError, ask("did:dimo:quick", true))
	close(ctl.may)
	wg.Wait()
}

// All of a node's DIDs and callers are one asker.
func TestAuthorize_ANodeIsOneAsker(t *testing.T) {
	var buf lockedBuffer
	ctl := &slowControl{slow: "did:dimo:slow", asked: make(chan struct{}, 9), may: make(chan struct{})}
	h := newLimitedHost(t, &buf, func(o *Options) {
		ctl.ControlSource, o.Control, o.turnWait, o.AuthorizeConcurrency = o.Control, ctl, 50*time.Millisecond, 1
	})
	ask := func(did, caller, vehicle string) int {
		status, _ := h.raw(http.MethodPost, "/authorize", h.node("n1", did), `{"caller":"`+caller+`","vehicle":"`+vehicle+`","abilities":["telemetry:read"]}`)
		return status
	}
	var wg sync.WaitGroup
	wg.Go(func() { ask(din1DID, renter, "did:dimo:slow") })
	<-ctl.asked
	assert.Equal(t, http.StatusServiceUnavailable, ask("did:dimo:vt1", "did:dimo:somebody", "did:dimo:quick"))
	assert.Equal(t, http.StatusServiceUnavailable, ask("did:dimo:vt1", "did:dimo:somebody", "did:dimo:quick"))
	said := 0
	for _, l := range buf.lines(t) {
		if l["message"] == "registered node has more questions than are answered at once" {
			assert.Equal(t, "n1", l["node"])
			said++
		}
	}
	assert.Equal(t, 1, said, "once a minute")
	close(ctl.may)
	wg.Wait()
}

// Some step aside before they wait. More of them wait as they are, and step aside when
// their turn comes.
func TestTurns_Aside(t *testing.T) {
	ts := newTurns(1, time.Minute)
	waits := func() int {
		ts.mu.Lock()
		defer ts.mu.Unlock()
		return ts.askers["a"].n
	}
	var aside atomic.Int64
	take := func(ctx context.Context, who string) (func(), bool) {
		return ts.take(ctx, who, func() { aside.Add(1) })
	}
	done, ok := take(t.Context(), "a")
	require.True(t, ok)
	assert.Equal(t, int64(1), aside.Load(), "it needn't wait")
	ctx, leave := context.WithCancel(t.Context())
	waiting := func(ctx context.Context, n int, want bool) *sync.WaitGroup {
		wg := &sync.WaitGroup{}
		was := waits()
		for range n {
			wg.Go(func() {
				d, ok := take(ctx, "a")
				if assert.Equal(t, want, ok) && ok {
					d()
				}
			})
		}
		require.Eventually(t, func() bool { return waits() == was+n }, 10*time.Second, time.Millisecond)
		return wg
	}
	some := waiting(ctx, costlyWaiting, false)
	assert.Eventually(t, func() bool { return aside.Load() == 1+costlyWaiting }, 10*time.Second, time.Millisecond)
	more := waiting(t.Context(), 2, true)
	time.Sleep(20 * time.Millisecond)
	assert.Equal(t, int64(1+costlyWaiting), aside.Load(), "no more than that")
	other, ok := take(t.Context(), "b")
	require.True(t, ok)
	other()
	leave()
	some.Wait()
	next := waiting(t.Context(), 1, true)
	assert.Eventually(t, func() bool { return aside.Load() == 3+costlyWaiting }, 10*time.Second, time.Millisecond, "there is room again")
	done()
	more.Wait()
	next.Wait()
	assert.Equal(t, int64(5+costlyWaiting), aside.Load(), "each once, with its turn")
	assert.Empty(t, ts.askers)
	assert.Zero(t, ts.all)
}
