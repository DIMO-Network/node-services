package mirror_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/mirror"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// What verified reads may cost the mirror, whoever asks for them.

// bubble is a mirror whose upstream is a function call away, so that it can run in
// a synctest bubble: time passes there only while everybody waits.
type bubble struct {
	*mirrored
	feed *feed
	hold atomic.Pointer[chan struct{}] // requests for a log wait until it is closed
	// answer comes before the feed's and hold. It returns nil to leave it to them.
	answer func(r *http.Request) *http.Response
}

func newBubble(t *testing.T, log *storetest.Log, st store.Store, logger zerolog.Logger) *bubble {
	t.Helper()
	b := &bubble{feed: &feed{text: map[int64]string{}}}
	b.feed.serve(slices.Clone(log.Lines))
	b.mirrored = newMirrorWith(t, st, mirror.Options{Upstream: "http://registry.example", Client: &http.Client{Transport: b}}, logger)
	b.sync()
	return b
}

func (b *bubble) RoundTrip(r *http.Request) (*http.Response, error) {
	if b.answer != nil {
		if resp := b.answer(r); resp != nil {
			return resp, nil
		}
	}
	w := httptest.NewRecorder()
	b.feed.ServeHTTP(w, r)
	if hold := b.hold.Load(); hold != nil && strings.HasSuffix(r.URL.Path, "/log/audit") {
		select {
		case <-*hold:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	return w.Result(), nil
}

func (b *bubble) holds() chan struct{} {
	hold := make(chan struct{})
	b.hold.Store(&hold)
	return hold
}

// read is a GET without a connection.
func (b *bubble) read(path, cacheControl string) reply {
	return b.readAs("192.0.2.1", path, cacheControl)
}

// readAs is read for the client at an address.
func (b *bubble) readAs(client, path, cacheControl string) reply {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.RemoteAddr = client + ":1234"
	r.Header.Set("Cache-Control", cacheControl)
	adaptor.FiberApp(b.app)(w, r)
	return reply{w.Code, w.Header(), w.Body.String()}
}

// unknown is the path of the nth DID that nobody has.
func unknown(n int) string {
	return "/did:dimo:bbbbbbbbbbbbbbbbbbbbbb" + string(rune('a'+n/26)) + string(rune('a'+n%26))
}

func (b *bubble) busy(got reply) {
	b.t.Helper()
	assert.Equal(b.t, http.StatusServiceUnavailable, got.status)
	assert.Contains(b.t, got.body, busy)
	assert.Equal(b.t, "1", got.header.Get("Retry-After"))
}

// An upstream that does not answer costs a reader five seconds.
func TestSlowUpstreamIsRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := storetest.New(t).Log(t, hourAgo())
		b := newBubble(t, log, nil, zerolog.Nop())
		defer close(b.holds())
		start := time.Now()
		got := b.read("/"+nobody, "")
		assert.Equal(t, http.StatusServiceUnavailable, got.status)
		assert.Contains(t, got.body, unverified)
		assert.Equal(t, 5*time.Second, time.Since(start))
	})
}

// Anybody can ask for DIDs that nobody has. Eight at a time are looked up, two for
// each client, and the next read is told to come back if it gets no place within a
// second. What the mirror holds is served all the while.
func TestAtMostEightReplaysAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := storetest.New(t).Log(t, hourAgo())
		held := person(t, log).DID
		b := newBubble(t, log, nil, zerolog.Nop())
		hold := b.holds()
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				got := b.readAs(fmt.Sprintf("192.0.2.%d", i/2), unknown(i), "")
				assert.Equal(t, http.StatusNotFound, got.status, "client %d", i/2)
			})
		}
		synctest.Wait()
		require.Len(t, b.feed.requests(), 8)
		for _, cc := range []string{"", "no-cache"} {
			start := time.Now()
			b.busy(b.readAs("192.0.2.100", "/"+nobody, cc))
			assert.Equal(t, time.Second, time.Since(start))
		}
		assert.Equal(t, http.StatusOK, b.readAs("192.0.2.100", "/"+held, "").status)
		assert.Empty(t, b.feed.requests())
		close(hold)
		wg.Wait()
		assert.Equal(t, http.StatusNotFound, b.readAs("192.0.2.100", "/"+nobody, "").status)
	})
}

// A client holds two of the places, however much it asks for, and a client is what
// the rate limit takes for one.
func TestAClientHoldsTwoPlaces(t *testing.T) {
	for name, addresses := range map[string][]string{
		"an address": {"192.0.2.1"}, "an IPv6 network": {"[2001:db8::1]", "[2001:db8::2]", "[2001:db8::3]"},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				log := storetest.New(t).Log(t, hourAgo())
				b := newBubble(t, log, nil, zerolog.Nop())
				hold := b.holds()
				var wg sync.WaitGroup
				var refused, served atomic.Int32
				for i := range 8 {
					wg.Go(func() {
						if b.readAs(addresses[i%len(addresses)], unknown(i), "").status == http.StatusNotFound {
							served.Add(1)
						} else {
							refused.Add(1)
						}
					})
				}
				synctest.Wait()
				assert.Len(t, b.feed.requests(), 2)
				b.hold.Store(nil)
				start := time.Now()
				assert.Equal(t, http.StatusNotFound, b.readAs("192.0.2.2", "/"+nobody, "").status)
				assert.Zero(t, time.Since(start), "another client does not wait")
				time.Sleep(1001 * time.Millisecond)
				assert.Equal(t, int32(6), refused.Load())
				close(hold)
				wg.Wait()
				assert.Equal(t, int32(2), served.Load())
			})
		})
	}
}

// A read waits a second for a place.
func TestAReadWaitsForAPlace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubble(t, storetest.New(t).Log(t, hourAgo()), nil, zerolog.Nop())
		hold := b.holds()
		var wg sync.WaitGroup
		for i := range 5 {
			wg.Go(func() { assert.Equal(t, http.StatusNotFound, b.read(unknown(i), "").status, "read %d", i) })
		}
		synctest.Wait()
		b.hold.Store(nil)
		time.Sleep(999 * time.Millisecond)
		close(hold)
		wg.Wait()
	})
}

// A client that asks 25 times a second for the latest of
// something that takes a while. Everybody else is served.
func TestAFloodOfOneClientIsItsOwnProblem(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := storetest.New(t).Log(t, hourAgo())
		honest := person(t, log).DID
		var big []string
		for range 8 {
			big = append(big, person(t, log).DID)
		}
		b := newBubble(t, log, nil, zerolog.Nop())
		b.answer = func(r *http.Request) *http.Response {
			if slices.Contains(big, strings.Split(r.URL.Path, "/")[1]) {
				time.Sleep(300 * time.Millisecond)
			}
			return nil
		}
		var wg sync.WaitGroup
		var refused atomic.Int32
		for i := range 100 {
			wg.Go(func() {
				time.Sleep(time.Duration(i) * 40 * time.Millisecond)
				// Some for what the honest client asks for: its reads must not share the fate of these.
				d := append(big, honest)[i%9]
				if b.readAs("192.0.2.66", "/"+d, "no-cache").status == http.StatusServiceUnavailable {
					refused.Add(1)
				}
			})
			if i%2 == 0 {
				wg.Go(func() {
					time.Sleep(time.Duration(i)*40*time.Millisecond + time.Millisecond)
					got := b.readAs("192.0.2.1", "/"+honest, "no-cache")
					assert.Equal(t, http.StatusOK, got.status, "read %d", i)
				})
			}
		}
		wg.Wait()
		assert.NotZero(t, refused.Load(), "there was a flood")
	})
}

// A read that finds another client's one for the same DID out of places does not
// share its refusal.
func TestNobodySharesARefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubble(t, storetest.New(t).Log(t, hourAgo()), nil, zerolog.Nop())
		var wg sync.WaitGroup
		until := make(chan struct{})
		wg.Go(func() { b.m.LookUpWithoutAPlace("another", nobody, until) })
		synctest.Wait()
		for range 3 {
			wg.Go(func() {
				start := time.Now()
				assert.Equal(t, http.StatusNotFound, b.read("/"+nobody, "").status)
				assert.Zero(t, time.Since(start))
			})
		}
		synctest.Wait()
		assert.Empty(t, b.feed.requests(), "they have joined it")
		close(until)
		wg.Wait()
	})
}

const mib = 1 << 20

// blanks is a body of n blanks, and then what comes once hold is closed.
type blanks struct {
	ctx  context.Context
	n    int
	hold chan struct{}
	then io.Reader
}

func (b *blanks) Read(p []byte) (int, error) {
	if b.n > 0 {
		n := min(b.n, len(p))
		for i := range p[:n] {
			p[i] = ' '
		}
		b.n -= n
		return n, nil
	}
	select {
	case <-b.hold:
		return b.then.Read(p)
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	}
}

func jsonAnswer(r *http.Request, body io.Reader) *http.Response {
	return &http.Response{StatusCode: 200, Request: r, ProtoMajor: 1, ProtoMinor: 1, ContentLength: -1,
		Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(body)}
}

// pads makes the upstream send n blanks before each answer about the DIDs. The rest
// comes once the channel is closed.
func (b *bubble) pads(n int, dids ...string) chan struct{} {
	hold := make(chan struct{})
	b.answer = func(r *http.Request) *http.Response {
		if !slices.Contains(dids, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "/log/audit")) {
			return nil
		}
		w := httptest.NewRecorder()
		b.feed.ServeHTTP(w, r)
		return jsonAnswer(r, &blanks{ctx: r.Context(), n: n, hold: hold, then: w.Result().Body})
	}
	return hold
}

// All that verified reads have fetched and not yet verified is at most 64 MiB. A
// read gives back what it took, however it ends.
func TestReplaysShareAByteBudget(t *testing.T) {
	const all = 64 * mib
	synctest.Test(t, func(t *testing.T) {
		log := storetest.New(t).Log(t, hourAgo())
		logged := &logBuffer{}
		b := newBubble(t, log, nil, zerolog.New(logged))
		require.Equal(t, int64(all), b.m.ReplayBytesLeft())
		dids := []string{person(t, log).DID, person(t, log).DID, person(t, log).DID}
		small := person(t, log).DID
		b.feed.serve(slices.Clone(log.Lines))

		var wg sync.WaitGroup
		// begin has two clients read 22 MiB each, and the rest is not there yet.
		begin := func(status int, message string) chan struct{} {
			t.Helper()
			hold := b.pads(22*mib, dids...)
			for i := range 2 {
				wg.Go(func() {
					got := b.readAs(fmt.Sprintf("192.0.2.%d", i), "/"+dids[i], "")
					assert.Equal(t, status, got.status, got.body)
					assert.Contains(t, got.body, message)
				})
			}
			synctest.Wait()
			assert.Equal(t, int64(all-44*mib), b.m.ReplayBytesLeft())
			return hold
		}

		hold := begin(http.StatusOK, "did:dimo:")
		start := time.Now()
		b.busy(b.readAs("192.0.2.9", "/"+dids[2], ""))
		assert.Zero(t, time.Since(start))
		assert.Equal(t, 1, logged.count("more than the mirror takes in at a time"))
		assert.Equal(t, int64(all-44*mib), b.m.ReplayBytesLeft(), "given back by the one that got no more")
		assert.Equal(t, http.StatusOK, b.readAs("192.0.2.9", "/"+small, "").status, "there is room for a small one")
		close(hold)
		wg.Wait()
		assert.Equal(t, int64(all), b.m.ReplayBytesLeft(), "after success")

		begin(http.StatusServiceUnavailable, unverified)
		time.Sleep(5 * time.Second)
		wg.Wait()
		assert.Equal(t, int64(all), b.m.ReplayBytesLeft(), "after a timeout")

		b.feed.serve(log.Lines[:1])
		b.feed.answers(func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{}]`)
			return true
		})
		hold = begin(http.StatusServiceUnavailable, unverified)
		close(hold)
		wg.Wait()
		assert.Equal(t, int64(all), b.m.ReplayBytesLeft(), "after a failure")
	})
}

// One read may not take in more than that either, over all the logs it needs.
func TestOneReplayStaysInTheByteBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := storetest.New(t).Log(t, hourAgo())
		b := newBubble(t, log, nil, zerolog.Nop())
		var controllers []*storetest.Controller
		var dids []string
		for range 4 {
			c := log.Controller()
			controllers, dids = append(controllers, c), append(dids, c.Head.DID)
		}
		car := log.Car(controllers[0])
		log.SunsetNow()
		for _, next := range controllers[1:] {
			log.Reveal(car, next)
		}
		b.feed.serve(log.Lines)
		close(b.pads(20*mib, dids[:3]...))
		assert.Equal(t, http.StatusOK, b.read("/"+car.Head.DID, "").status)
		log.Reveal(car, nil)
		b.feed.serve(log.Lines)
		close(b.pads(20*mib, dids...))
		b.busy(b.read("/"+car.Head.DID, ""))
		assert.Equal(t, int64(64*mib), b.m.ReplayBytesLeft())
	})
}

// ---------------------------------------------------------------- controllers

// A car can have had any number of controllers. For what the mirror holds of its
// log it has their logs too. Only the others are fetched, and sixteen at most.
func TestPastControllersAreNotFetched(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, hourAgo())
	first := log.Controller()
	car := log.Car(first)
	log.SunsetNow()
	of := first
	for range 17 {
		of = log.Controller()
		log.Reveal(car, of)
	}
	a := newAhead(t, fx, log)
	d := car.Head.DID
	audit := func(d string) string { return "/" + d + "/log/audit no-cache" }
	latest := func() {
		t.Helper()
		got := a.getWith("/"+d+"/data", "no-cache")
		assert.Equal(t, http.StatusOK, got.status, got.body)
		assert.Contains(t, got.body, car.Head.CID)
	}
	// What it takes from its store counts as well.
	var took int64
	a.feed.answers(func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/registry/entries" {
			took = 64*mib - a.m.ReplayBytesLeft()
		}
		return false
	})
	latest()
	a.feed.answers(nil)
	assert.Equal(t, []string{audit(d), "/registry/entries no-cache"}, a.feed.requests())
	needed := 0
	for _, l := range log.Lines {
		if l.Op != nil && l.Op.CID != of.Head.CID { // the last one has signed nothing yet
			text, err := json.Marshal(l)
			require.NoError(t, err)
			needed += len(text)
		}
	}
	assert.GreaterOrEqual(t, took, int64(needed))
	assert.Less(t, took, int64(needed+1000))

	// The next one is by a controller that has rotated its key since.
	next := log.Controller()
	of.Head = log.Person(of.Key, of.Key.DIDKey(), &of.Head)
	log.Reveal(car, next)
	a.publish()
	latest()
	assert.Equal(t, []string{audit(d), audit(of.Head.DID), "/registry/entries no-cache"}, a.feed.requests())

	// So is this one, whose log the mirror has in part, for an operation long ago.
	first.Head = log.Person(first.Key, first.Key.DIDKey(), &first.Head)
	log.Reveal(car, first)
	log.Reveal(car, nil)
	a.publish()
	latest()
	assert.Equal(t, []string{audit(d), audit(of.Head.DID), audit(next.Head.DID), audit(first.Head.DID), "/registry/entries no-cache"}, a.feed.requests())

	// A mirror that holds nothing of the car would have to fetch them all.
	empty := newMirrorWith(t, nil, mirror.Options{Upstream: a.feed.srv.URL}, zerolog.Nop())
	a.feed.serve(log.Lines[:1])
	empty.sync()
	a.publish()
	empty.refused("/"+d, "", unverified)
}

// ---------------------------------------------------------------- holes

// A record that the registry vouched for, at a seq that the mirror has passed, and
// that the mirror does not hold: its store has a hole, or somebody else has the
// receipt key. Neither goes away by itself, so the log says it loud.
func TestAHoleIsAnError(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, hourAgo())
	k := newKey(t)
	one := log.Person(k, k.did, nil)
	two := log.Person(k, k.did, &one)
	log.Entry(fx.Sign(did.KindReceiptKey, nil, ptr(fx.Receipt2.DIDKey()), nil))
	missing := person(t, log)
	log.SunsetNow()
	last := log.Controller().Head

	// Its upstream skipped seq 3 and seq 5. Seqs may skip, so it could not tell.
	logged := &logBuffer{}
	f := newFeed(t, slices.Concat(log.Lines[:2], log.Lines[3:4], log.Lines[5:]))
	mi := newMirrorWith(t, nil, mirror.Options{Upstream: f.srv.URL}, zerolog.New(logged))
	mi.sync()
	require.Equal(t, last.Seq, mi.m.Applied())
	alarms := func(path, cc string, want int) {
		t.Helper()
		before := logged.count(hole)
		mi.refused(path, cc, unverified)
		assert.Equal(t, want, logged.count(hole)-before)
	}
	f.serve(log.Lines)
	alarms("/"+one.DID, "no-cache", 1)
	alarms("/"+missing.DID, "", 1)
	assert.Equal(t, 2, logged.count(`"level":"error"`))
	for _, l := range []did.OpLine{two, missing} {
		assert.Equal(t, 1, logged.count(fmt.Sprintf(`"seq":%d,"applied":%d`, l.Seq, last.Seq)))
	}

	// One that the mirror does hold, in another place.
	f.answers(func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/"+one.DID+"/log/audit" {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		text, err := json.Marshal([]did.OpLine{one, one})
		assert.NoError(t, err)
		_, _ = w.Write(text)
		return true
	})
	alarms("/"+one.DID, "no-cache", 0)
	f.answers(nil)

	// Another one in the place of a record that it holds.
	other := one
	other.CreatedAt = did.FormatCreatedAt(log.At().Add(-time.Hour))
	served := slices.Clone(log.Lines)
	served[1] = storetest.Seal(t, fx.Receipt, did.Line{Op: &other})
	f.serve(served)
	alarms("/"+one.DID, "no-cache", 1)

	// Anybody can send one that nobody vouched for.
	unvouched := two
	unvouched.Receipt = other.Receipt
	served = slices.Clone(log.Lines)
	served[2].Op = &unvouched
	f.serve(served)
	alarms("/"+one.DID, "no-cache", 0)

	// The same for an entry.
	f = newFeed(t, slices.Concat(log.Lines[:3], log.Lines[4:5]))
	mi = newMirrorWith(t, nil, mirror.Options{Upstream: f.srv.URL}, zerolog.New(logged))
	mi.sync()
	f.serve(log.Lines[:5])
	alarms("/registry/entries", "no-cache", 1)
	entry := *log.Lines[3].Entry
	entry.Receipt = other.Receipt
	served = slices.Clone(log.Lines[:5])
	served[3].Entry = &entry
	f.serve(served)
	alarms("/registry/entries", "no-cache", 0)
}
