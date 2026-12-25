package deliver

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/defaultmodule"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"
	"golang.org/x/time/rate"

	"github.com/DIMO-Network/node-services/internal/ingest"

	"github.com/DIMO-Network/node-services/relay/internal/metrics"
)

const (
	signalsTopic = "topic.device.signals"
	eventsTopic  = "topic.device.events"
)

// fakeRoutes routes token n to node as did:dimo:car<n>.
type fakeRoutes struct {
	mu     sync.Mutex
	routes map[string]map[uint64]Route
	paused bool
}

func (f *fakeRoutes) set(node string, tok uint64, since time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.routes == nil {
		f.routes = map[string]map[uint64]Route{}
	}
	if f.routes[node] == nil {
		f.routes[node] = map[uint64]Route{}
	}
	f.routes[node][tok] = Route{VehicleDID: car(tok), Since: since}
}

func (f *fakeRoutes) drop(node string, tok uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.routes[node], tok)
}

// connected is the controller connecting tok again, which changes nothing else.
func (f *fakeRoutes) connected(node string, tok uint64, at time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r := f.routes[node][tok]
	r.Connected = at
	f.routes[node][tok] = r
}

func (f *fakeRoutes) pause(v bool) { f.mu.Lock(); defer f.mu.Unlock(); f.paused = v }

func (f *fakeRoutes) ByToken(node string, tok uint64) (Route, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.routes[node][tok]
	return r, ok
}

func (f *fakeRoutes) Earliest(node string) (t time.Time, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.routes[node] {
		if !ok || r.Since.Before(t) {
			t, ok = r.Since, true
		}
	}
	return t, ok
}

func (f *fakeRoutes) Wait(ctx context.Context) error {
	for {
		f.mu.Lock()
		p := f.paused
		f.mu.Unlock()
		if !p {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func car(tok uint64) string { return fmt.Sprintf("did:dimo:car%d", tok) }

// fakeNode is a node's din. answer, when set, decides what it says to a whole
// request. Otherwise it answers as din does, from what judge says of each event:
// everything is stored or nothing, times and headers are looked at before grants,
// and a refusal lists its events when the relay asks for that.
type fakeNode struct {
	*httptest.Server
	mu     sync.Mutex
	got    []string // "<vehicle>/<speed>" in order, one per event taken
	ids    []string
	posts  int
	sent   int                                                 // events in all of posts
	limits int                                                 // answers of 429
	answer func(w http.ResponseWriter, vehicles []string) bool // true: answered
	judge  func(e fakeEvent) ingest.Code
	rtt    time.Duration // of each request
	limit  *rate.Limiter
	batch  func(events []fakeEvent, size int) // hears of each request
	hook   func()
}

// during runs f while the relay waits for an answer, so that whatever the relay
// sends after that it sends knowing what f did.
func (n *fakeNode) during(t *testing.T, f func()) {
	t.Helper()
	done := make(chan struct{})
	n.mu.Lock()
	n.hook = func() { f(); close(done) }
	n.mu.Unlock()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("no request")
	}
}

type fakeEvent struct {
	ID, Subject string
	Time        time.Time
	Data        struct {
		Signals []struct{ Value float64 }
	}
}

func (e fakeEvent) String() string {
	return e.Subject + "/" + strconv.FormatFloat(e.Data.Signals[0].Value, 'f', -1, 64)
}

// clock judges times as a din whose clock is off by skew.
func clock(skew time.Duration) func(fakeEvent) ingest.Code {
	return func(e fakeEvent) ingest.Code { return ingest.TimeCode(e.Time, time.Now().Add(skew)) }
}

func noGrant(cars ...uint64) func(fakeEvent) ingest.Code {
	return judgeCars(ingest.CodeNoGrant, cars...)
}

func judgeCars(code ingest.Code, cars ...uint64) func(fakeEvent) ingest.Code {
	return func(e fakeEvent) ingest.Code {
		if slices.ContainsFunc(cars, func(n uint64) bool { return car(n) == e.Subject }) {
			return code
		}
		return ""
	}
}

// refusals answers events as judged, and is false when none is refused.
func (n *fakeNode) refusals(w http.ResponseWriter, r *http.Request, events []fakeEvent) bool {
	var early, late []ingest.Refused
	for i, e := range events {
		switch code := n.judge(e); code {
		case "":
		case ingest.CodeTimeAhead, ingest.CodeTimeOld, ingest.CodeMalformed:
			early = append(early, ingest.Refused{Index: i, ID: e.ID, Code: code})
		default:
			late = append(late, ingest.Refused{Index: i, ID: e.ID, Code: code})
		}
	}
	refused := early
	if len(early) == 0 {
		refused = late
	}
	if len(refused) == 0 {
		return false
	}
	first := refused[0]
	status, reason := http.StatusBadRequest, "validation: no"
	switch first.Code {
	case ingest.CodeNoGrant:
		status, reason = http.StatusForbidden, "forbidden: not authorized: no grant (not_covered)"
		w.Header().Set("X-Dimo-Refusal", "grant:not_covered")
	case ingest.CodeUnavailable:
		status, reason = http.StatusServiceUnavailable, ""
		w.Header().Set("Retry-After", "5")
	case ingest.CodeTimeAhead:
		reason = "validation: time 2026-01-01T00:00:00Z is more than 5m0s ahead of din's clock"
	case ingest.CodeTimeOld:
		reason = "validation: time 2000-01-01T00:00:00Z is more than 8760h0m0s old"
	}
	if status == http.StatusBadRequest {
		w.Header().Set("X-Dimo-Refusal", "event")
	}
	text := fmt.Sprintf("event %d (%s): %s", first.Index, first.ID, reason)
	if status == http.StatusServiceUnavailable {
		text = "authorization temporarily unavailable"
	}
	if !ingest.IsRefusals(r.Header.Get("Accept")) {
		http.Error(w, text, status)
		return true
	}
	b, _ := ingest.Marshal(text, refused)
	w.Header().Set("Content-Type", ingest.RefusalsType)
	w.WriteHeader(status)
	_, _ = w.Write(b)
	return true
}

func newFakeNode(t *testing.T) *fakeNode {
	t.Helper()
	n := &fakeNode{}
	n.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var events []fakeEvent
		body, err := io.ReadAll(r.Body)
		if err == nil {
			err = json.Unmarshal(body, &events)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var vehicles []string
		for _, e := range events {
			vehicles = append(vehicles, e.Subject)
		}
		n.mu.Lock()
		rtt := n.rtt
		n.mu.Unlock()
		time.Sleep(rtt)
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.batch != nil {
			n.batch(events, len(body))
		}
		if h := n.hook; h != nil {
			n.hook = nil
			h()
		}
		n.posts++
		n.sent += len(events)
		if n.limit != nil && !n.limit.AllowN(time.Now(), len(events)) {
			n.limits++
			w.Header().Set("Retry-After", "1")
			http.Error(w, "too many events a second, retry after the delay", http.StatusTooManyRequests)
			return
		}
		if n.answer != nil && n.answer(w, vehicles) {
			return
		}
		if n.judge != nil && n.refusals(w, r, events) {
			return
		}
		for _, e := range events {
			n.got = append(n.got, e.String())
			n.ids = append(n.ids, e.ID)
		}
	}))
	t.Cleanup(n.Close)
	return n
}

func (n *fakeNode) set(f func(w http.ResponseWriter, vehicles []string) bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.answer, n.judge = f, nil
}

// judges makes the node judge each event, and nothing else.
func (n *fakeNode) judges(f func(e fakeEvent) ingest.Code) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.answer, n.judge = nil, f
}

func (n *fakeNode) taken() []string { n.mu.Lock(); defer n.mu.Unlock(); return slices.Clone(n.got) }
func (n *fakeNode) requests() int   { n.mu.Lock(); defer n.mu.Unlock(); return n.posts }
func refuse(status int, refusal string) func(http.ResponseWriter, []string) bool {
	return func(w http.ResponseWriter, _ []string) bool {
		if refusal != "" {
			w.Header().Set("X-Dimo-Refusal", refusal)
		}
		http.Error(w, "no", status)
		return true
	}
}

type bed struct {
	t      *testing.T
	kafka  *kfake.Cluster
	prod   *kgo.Client
	routes *fakeRoutes
	start  time.Time
}

func newBed(t *testing.T) *bed { t.Helper(); return newBedOf(t, 2) }

func newBedOf(t *testing.T, partitions int32) *bed {
	t.Helper()
	c, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(partitions, signalsTopic, eventsTopic), kfake.GroupMinSessionTimeout(time.Second))
	require.NoError(t, err)
	t.Cleanup(c.Close)
	p, err := kgo.NewClient(kgo.SeedBrokers(c.ListenAddrs()...))
	require.NoError(t, err)
	t.Cleanup(p.Close)
	return &bed{t: t, kafka: c, prod: p, routes: &fakeRoutes{}, start: time.Now().Add(-time.Hour)}
}

func did(contract string, tok uint64) string {
	return fmt.Sprintf("did:erc721:137:%s:%d", contract, tok)
}

// produce writes a speed reading of vehicle tok, produced at.
func (b *bed) produce(tok uint64, speed float64, at time.Time) {
	b.t.Helper()
	key := did(testContract, tok)
	b.record(key, key, speed, at)
}

func (b *bed) record(key, subject string, speed float64, at time.Time) {
	b.t.Helper()
	h := header("1", cloudevent.TypeSignals)
	h.Subject, h.ID, h.Time = subject, fmt.Sprintf("%s-%v", key, speed), at
	v, err := json.Marshal(vss.PackSignals(h, []vss.Signal{{Data: vss.SignalData{Timestamp: at, Name: "speed", ValueNumber: speed}}}))
	require.NoError(b.t, err)
	require.NoError(b.t, b.prod.ProduceSync(b.t.Context(), &kgo.Record{Topic: signalsTopic, Key: []byte(key), Value: v, Timestamp: at}).FirstErr())
}

func (b *bed) worker(node string, url string) *Worker {
	b.t.Helper()
	defs, _, err := defaultmodule.LoadSignalAndEventNameMap()
	require.NoError(b.t, err)
	_, signer := testKey(b.t)
	d := &Din{URL: url, Client: &http.Client{Timeout: 2 * time.Second}}
	return &Worker{
		NodeID: node, RelayDID: testRelay, ChainID: 137, Contract: testContract, Defs: defs, Routes: b.routes, Signer: signer,
		Din: func() (*Din, error) { return d, nil }, Delivered: func(string) {},
		Backoff: func(int) time.Duration { return 10 * time.Millisecond }, Limits: DefaultLimits, GrantHold: time.Minute, GiveUp: 72 * time.Hour, Now: time.Now,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

// run runs w until the returned stop, which waits for it.
func (b *bed) run(w *Worker) (stop func()) {
	b.t.Helper()
	return b.runOn(w, signalsTopic, eventsTopic)
}

func (b *bed) runOn(w *Worker, topics ...string) (stop func()) {
	b.t.Helper()
	since, _ := b.routes.Earliest(w.NodeID)
	c, err := kgo.NewClient(append(w.KafkaOpts(since, topics...), kgo.SeedBrokers(b.kafka.ListenAddrs()...), kgo.FetchMaxWait(50*time.Millisecond))...)
	require.NoError(b.t, err)
	w.Kafka = c
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	stop = sync.OnceFunc(func() {
		cancel()
		<-done //nolint:errcheck // Run returns the cancellation
		c.Close()
	})
	b.t.Cleanup(stop)
	return stop
}

func eventually(t *testing.T, want []string, n *fakeNode) {
	t.Helper()
	if !assert.Eventually(t, func() bool {
		got := n.taken()
		slices.Sort(got)
		w := slices.Clone(want)
		slices.Sort(w)
		return slices.Equal(got, w)
	}, 10*time.Second, 10*time.Millisecond) {
		t.Fatalf("got %v, want %v", n.taken(), want)
	}
}

// arrived is eventually for a node that may be sent an event twice.
func arrived(t *testing.T, want []string, n *fakeNode) {
	t.Helper()
	distinct := func() []string {
		got := n.taken()
		slices.Sort(got)
		return slices.Compact(got)
	}
	w := slices.Sorted(slices.Values(want))
	if !assert.Eventually(t, func() bool { return slices.Equal(distinct(), w) }, 10*time.Second, 10*time.Millisecond) {
		t.Fatalf("got %v, want %v", distinct(), w)
	}
}

func committed(b *bed, node string) int64 {
	b.t.Helper()
	var n int64
	for _, ps := range committedOffsets(b, node) {
		n += ps
	}
	return n
}

func TestWorker_DeliversOnlyRoutedVehicles(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.routes.set("a", 1, b.start)
	b.produce(1, 10, time.Now())
	b.produce(2, 20, time.Now())
	b.record(did("0x9c94C395cBcBDe662235E0A9d3bB87Ad708561BA", 1), did("0x9c94C395cBcBDe662235E0A9d3bB87Ad708561BA", 1), 30, time.Now()) // a device with the car's number
	b.record(did(testContract, 1), did(testContract, 2), 40, time.Now())                                                                 // car 2's data under car 1's key
	b.produce(1, 11, time.Now())
	b.run(b.worker("a", n.URL))
	eventually(t, []string{car(1) + "/10", car(1) + "/11"}, n)
	require.Eventually(t, func() bool { return committed(b, "a") == 5 }, 5*time.Second, 10*time.Millisecond, "skipped records are finished too")
	assert.Equal(t, []string{car(1) + "/10", car(1) + "/11"}, n.taken(), "in order")
}

// Nothing from before the controller's choice is sent, wherever it comes from: a
// new group, a group left behind, or a backlog.
func TestWorker_NeverSendsThePast(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	now := time.Now()
	b.produce(1, 1, now.Add(-2*time.Hour))
	b.routes.set("a", 1, now.Add(-time.Minute))
	b.produce(1, 2, now)
	stop := b.run(b.worker("a", n.URL))
	eventually(t, []string{car(1) + "/2"}, n)
	require.Eventually(t, func() bool { return committed(b, "a") > 0 }, 5*time.Second, 10*time.Millisecond)
	stop()

	// Nobody connected for a while; then car 2 is, and the group's offset is
	// from before that.
	b.routes.drop("a", 1)
	b.produce(2, 3, time.Now())
	time.Sleep(5 * time.Millisecond)
	b.routes.set("a", 2, time.Now())
	time.Sleep(5 * time.Millisecond)
	b.produce(2, 4, time.Now())
	b.run(b.worker("a", n.URL))
	eventually(t, []string{car(1) + "/2", car(2) + "/4"}, n)
}

// A node that can't be reached when its first vehicle connects still gets
// everything from that moment, also when the relay restarts meanwhile.
func TestWorker_NewNodeDownFromTheStart(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.routes.set("a", 1, time.Now().Add(-time.Second))
	n.set(refuse(http.StatusServiceUnavailable, ""))
	b.produce(1, 1, time.Now())
	stop := b.run(b.worker("a", n.URL))
	require.Eventually(t, func() bool { return n.requests() > 1 }, 5*time.Second, 5*time.Millisecond)
	stop()
	b.produce(1, 2, time.Now())
	n.set(nil)
	b.run(b.worker("a", n.URL))
	eventually(t, []string{car(1) + "/1", car(1) + "/2"}, n)
}

func TestWorker_RelayRefusedKeepsBacklog(t *testing.T) {
	for name, refusal := range map[string]string{"off the list": "relay", "bad signature": "signature", "an old din": ""} {
		t.Run(name, func(t *testing.T) {
			b, n := newBed(t), newFakeNode(t)
			b.routes.set("a", 1, b.start)
			n.set(refuse(http.StatusForbidden, refusal))
			w := b.worker("a", n.URL)
			w.Backoff = func(int) time.Duration { return 0 }
			shortRetryAfter(t)
			b.run(w)
			b.produce(1, 1, time.Now())
			require.Eventually(t, func() bool { return n.requests() > 2 && w.RefusesRelay() }, 10*time.Second, 5*time.Millisecond)
			assert.Zero(t, committed(b, "a"))
			assert.False(t, w.OldestUnsent().IsZero())
			n.set(nil)
			eventually(t, []string{car(1) + "/1"}, n)
			require.Eventually(t, func() bool { return !w.RefusesRelay() && w.OldestUnsent().IsZero() }, 5*time.Second, 5*time.Millisecond)
		})
	}
}

func TestWorker_StopsWithdrawnBacklog(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.routes.set("a", 1, b.start)
	b.routes.set("a", 2, b.start)
	n.set(refuse(http.StatusServiceUnavailable, ""))
	b.produce(1, 1, time.Now())
	b.produce(2, 1, time.Now())
	b.run(b.worker("a", n.URL))
	n.during(t, func() { b.routes.drop("a", 1) })
	n.set(nil)
	eventually(t, []string{car(2) + "/1"}, n)

	// Withdrawn and connected again: the backlog stays unsent.
	n.set(refuse(http.StatusServiceUnavailable, ""))
	b.produce(2, 2, time.Now())
	n.during(t, func() { b.routes.set("a", 2, time.Now()) })
	n.set(nil)
	time.Sleep(2 * time.Millisecond) // Kafka's times are whole milliseconds
	b.produce(2, 3, time.Now())
	eventually(t, []string{car(2) + "/1", car(2) + "/3"}, n)
}

// Withdrawn while the next request waits for its turn at the relay's pace: that one
// doesn't go either.
func TestWorker_WithdrawnWhileItWaitsForThePace(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	b.route("a", 1)
	var recs []*kgo.Record
	for i := range paceBurst + 2*DefaultLimits.MaxEvents {
		recs = append(recs, b.reading(1, float64(i), time.Now()))
	}
	b.many(recs...)
	b.run(b.worker("a", n.URL))
	require.Eventually(t, func() bool { return len(n.taken()) >= paceBurst }, 20*time.Second, time.Millisecond)
	time.Sleep(100 * time.Millisecond) // the next one waits for 2 s
	b.routes.drop("a", 1)
	had := len(n.taken())
	b.finished("a")
	assert.Len(t, n.taken(), had)
}

// Killed between the node's 200 and the commit, the relay sends again, and the
// node can tell by the id.
func TestWorker_CommitsOnlyAfter200(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.routes.set("a", 1, b.start)
	w := b.worker("a", n.URL)
	delivered, killed := make(chan struct{}), make(chan struct{})
	w.Delivered = func(string) { delivered <- struct{}{}; <-killed } // after the 200, before the commit
	kill := b.runToKill(w)
	b.produce(1, 1, time.Now())
	select {
	case <-delivered:
	case <-time.After(10 * time.Second):
		t.Fatal("nothing delivered")
	}
	assert.Zero(t, committed(b, "a"))
	kill(func() { close(killed) })
	assert.Zero(t, committed(b, "a"))

	b.run(b.worker("a", n.URL))
	eventually(t, []string{car(1) + "/1", car(1) + "/1"}, n)
	n.mu.Lock()
	defer n.mu.Unlock()
	assert.Equal(t, n.ids[0], n.ids[1])
}

func TestWorker_PausedSkipsNothing(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.routes.set("a", 1, b.start)
	b.run(b.worker("a", n.URL))
	b.produce(1, 1, time.Now())
	eventually(t, []string{car(1) + "/1"}, n)
	b.routes.pause(true)
	for i := 2; i < 6; i++ {
		b.produce(1, float64(i), time.Now())
	}
	time.Sleep(200 * time.Millisecond)
	assert.Len(t, n.taken(), 1)
	b.routes.pause(false)
	eventually(t, []string{car(1) + "/1", car(1) + "/2", car(1) + "/3", car(1) + "/4", car(1) + "/5"}, n)
}

func TestWorker_CountsLostRecords(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	metrics.Lost.DeleteLabelValues("lossy")
	b.routes.set("lossy", 1, b.start)
	b.produce(1, 1, time.Now())
	stop := b.run(b.worker("lossy", n.URL))
	eventually(t, []string{car(1) + "/1"}, n)
	require.Eventually(t, func() bool { return committed(b, "lossy") == 1 }, 5*time.Second, 5*time.Millisecond)
	stop()
	for i := 2; i < 5; i++ {
		b.produce(1, float64(i), time.Now())
	}
	deleteBefore(b, did(testContract, 1), 3) // retention took 2 and 3
	b.run(b.worker("lossy", n.URL))
	eventually(t, []string{car(1) + "/1", car(1) + "/4"}, n)
	assert.EqualValues(t, 2, testutil.ToFloat64(metrics.Lost.WithLabelValues("lossy")))
}

func TestBackoff(t *testing.T) {
	assert.InDelta(t, 5, Backoff(0).Seconds(), 1)
	assert.LessOrEqual(t, Backoff(1000), 5*time.Minute)
	assert.GreaterOrEqual(t, Backoff(1000), 4*time.Minute)
}

// Five nodes at once: healthy, down, refusing one car, refusing the relay, and
// one with a broken clock. The healthy one is never held back, and the others
// lose nothing that is theirs.
func TestNodesDoNotBlockEachOther(t *testing.T) {
	shortRetryAfter(t)
	b := newBed(t)
	nodes := map[string]*fakeNode{}
	for _, id := range []string{"ok", "down", "one-car", "relay", "clock"} {
		nodes[id] = newFakeNode(t)
		for tok := uint64(1); tok <= 3; tok++ {
			b.routes.set(id, tok, b.start)
		}
	}
	nodes["down"].set(func(http.ResponseWriter, []string) bool {
		time.Sleep(100 * time.Millisecond)
		panic(http.ErrAbortHandler)
	})
	nodes["one-car"].judges(noGrant(2))
	nodes["relay"].set(refuse(http.StatusForbidden, "relay"))
	nodes["clock"].judges(clock(-time.Hour)) // every event is in its future
	for id, n := range nodes {
		b.run(b.worker(id, n.URL))
	}
	var all, notTwo []string
	for i := range 10 {
		for tok := uint64(1); tok <= 3; tok++ {
			b.produce(tok, float64(i), time.Now())
			e := fmt.Sprintf("%s/%d", car(tok), i)
			all = append(all, e)
			if tok != 2 {
				notTwo = append(notTwo, e)
			}
		}
	}
	eventually(t, all, nodes["ok"])
	eventually(t, notTwo, nodes["one-car"])
	for _, id := range []string{"down", "relay", "clock"} {
		assert.Empty(t, nodes[id].taken(), id)
		assert.Zero(t, committed(b, id), id)
		nodes[id].set(nil)
	}
	for _, id := range []string{"down", "relay", "clock"} {
		arrived(t, all, nodes[id])
	}
}
