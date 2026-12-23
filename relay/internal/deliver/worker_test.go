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
	"sync/atomic"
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

// fakeNode is a node's din: answer decides what it says to one request.
type fakeNode struct {
	*httptest.Server
	mu     sync.Mutex
	got    []string // "<vehicle>/<speed>" in order, one per event taken
	ids    []string
	posts  int
	answer func(w http.ResponseWriter, vehicles []string) bool // true: answered
}

func newFakeNode(t *testing.T) *fakeNode {
	t.Helper()
	n := &fakeNode{}
	n.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var events []struct {
			ID, Subject string
			Data        struct {
				Signals []struct{ Value float64 }
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&events); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var vehicles []string
		for _, e := range events {
			vehicles = append(vehicles, e.Subject)
		}
		n.mu.Lock()
		defer n.mu.Unlock()
		n.posts++
		if n.answer != nil && n.answer(w, vehicles) {
			return
		}
		for _, e := range events {
			n.got = append(n.got, e.Subject+"/"+strconv.FormatFloat(e.Data.Signals[0].Value, 'f', -1, 64))
			n.ids = append(n.ids, e.ID)
		}
	}))
	t.Cleanup(n.Close)
	return n
}

func (n *fakeNode) set(f func(w http.ResponseWriter, vehicles []string) bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.answer = f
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

func refuseCar(tok uint64, refusal string) func(http.ResponseWriter, []string) bool {
	return func(w http.ResponseWriter, vehicles []string) bool {
		return slices.Contains(vehicles, car(tok)) && refuse(http.StatusForbidden, refusal)(w, nil)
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
	c, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(partitions, signalsTopic, eventsTopic))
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
		Din: func() (*Din, error) { return d, nil }, Delivered: func(string) {}, Refused: func(string) {},
		Backoff: func(int) time.Duration { return 10 * time.Millisecond }, Limits: DefaultLimits, GrantHold: time.Minute, MalformedHold: time.Hour, Now: time.Now,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

// run runs w until the returned stop, which waits for it.
func (b *bed) run(w *Worker) (stop func()) {
	b.t.Helper()
	since, _ := b.routes.Earliest(w.NodeID)
	c, err := kgo.NewClient(append(w.KafkaOpts(since, signalsTopic, eventsTopic), kgo.SeedBrokers(b.kafka.ListenAddrs()...), kgo.FetchMaxWait(50*time.Millisecond))...)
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

// A node whose clock is wrong calls everything malformed. That is the node.
func TestWorker_BrokenNodeKeepsBacklog(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	shortRetryAfter(t)
	b.routes.set("a", 1, b.start)
	b.routes.set("a", 2, b.start)
	for i := range 3 {
		b.produce(1, float64(i), time.Now())
		b.produce(2, float64(i), time.Now())
	}
	n.set(refuse(http.StatusBadRequest, "event"))
	b.run(b.worker("a", n.URL))
	require.Eventually(t, func() bool { return n.requests() > 15 }, 10*time.Second, 5*time.Millisecond)
	assert.Zero(t, committed(b, "a"))
	n.set(nil)
	arrived(t, []string{car(1) + "/0", car(1) + "/1", car(1) + "/2", car(2) + "/0", car(2) + "/1", car(2) + "/2"}, n)
}

func TestWorker_OneBadEventIsDropped(t *testing.T) {
	// One partition, so one batch: car 2 alone in a batch would be doubted for
	// MalformedHold instead (TestWorker_MalformedHold).
	b, n := newBedOf(t, 1), newFakeNode(t)
	b.routes.set("a", 1, b.start)
	b.routes.set("a", 2, b.start)
	for i := range 4 {
		b.produce(1, float64(i), time.Now())
	}
	b.produce(2, 9, time.Now())
	n.set(func(w http.ResponseWriter, vehicles []string) bool {
		return slices.Contains(vehicles, car(2)) && refuse(http.StatusBadRequest, "event")(w, nil)
	})
	b.run(b.worker("a", n.URL))
	arrived(t, []string{car(1) + "/0", car(1) + "/1", car(1) + "/2", car(1) + "/3"}, n)
	require.Eventually(t, func() bool { return committed(b, "a") == 5 }, 5*time.Second, 10*time.Millisecond)
}

// One vehicle alone can't tell a broken node from a broken event, so the node is
// doubted for a while, and then believed.
func TestWorker_MalformedHold(t *testing.T) {
	shortRetryAfter(t)
	b, n := newBed(t), newFakeNode(t)
	b.routes.set("a", 1, b.start)
	n.set(refuse(http.StatusBadRequest, "event"))
	w := b.worker("a", n.URL)
	var ahead atomic.Int64
	w.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	b.run(w)
	b.produce(1, 1, time.Now())
	require.Eventually(t, func() bool { return n.requests() > 5 }, 5*time.Second, 5*time.Millisecond)
	assert.Zero(t, committed(b, "a"))
	ahead.Store(int64(time.Hour))
	require.Eventually(t, func() bool { return committed(b, "a") == 1 }, 5*time.Second, 5*time.Millisecond)
	n.set(nil)
	b.produce(1, 2, time.Now())
	eventually(t, []string{car(1) + "/2"}, n)
}

func TestWorker_GrantHold(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.routes.set("a", 1, b.start)
	b.routes.set("a", 2, b.start)
	n.set(refuseCar(2, "grant:not_covered"))
	w := b.worker("a", n.URL)
	var clock atomic.Int64
	clock.Store(time.Now().UnixNano())
	w.Now = func() time.Time { return time.Unix(0, clock.Load()) }
	var mu sync.Mutex
	var refused, delivered []string
	w.Refused = func(v string) { mu.Lock(); defer mu.Unlock(); refused = append(refused, v) }
	w.Delivered = func(v string) { mu.Lock(); defer mu.Unlock(); delivered = append(delivered, v) }
	b.run(w)
	b.produce(1, 1, time.Now())
	b.produce(2, 1, time.Now())
	eventually(t, []string{car(1) + "/1"}, n)
	require.Eventually(t, func() bool { return committed(b, "a") == 2 }, 5*time.Second, 5*time.Millisecond)

	// Held: its events don't reach the node at all.
	posts := n.requests()
	b.produce(2, 2, time.Now())
	require.Eventually(t, func() bool { return committed(b, "a") == 3 }, 5*time.Second, 5*time.Millisecond)
	assert.Equal(t, posts, n.requests())

	n.set(nil)
	clock.Add(int64(w.GrantHold) + 1)
	b.produce(2, 3, time.Now())
	eventually(t, []string{car(1) + "/1", car(2) + "/3"}, n)
	// The worker reports it only once it has read the node's answer.
	require.Eventually(t, func() bool { mu.Lock(); defer mu.Unlock(); return slices.Contains(delivered, car(2)) }, 5*time.Second, 5*time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{car(2)}, refused)
}

func TestWorker_StopsWithdrawnBacklog(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.routes.set("a", 1, b.start)
	b.routes.set("a", 2, b.start)
	n.set(refuse(http.StatusServiceUnavailable, ""))
	b.produce(1, 1, time.Now())
	b.produce(2, 1, time.Now())
	b.run(b.worker("a", n.URL))
	require.Eventually(t, func() bool { return n.requests() > 1 }, 5*time.Second, 5*time.Millisecond)
	b.routes.drop("a", 1)
	time.Sleep(50 * time.Millisecond) // a request in flight is past stopping
	n.set(nil)
	eventually(t, []string{car(2) + "/1"}, n)

	// Withdrawn and connected again: the backlog stays unsent.
	n.set(refuse(http.StatusServiceUnavailable, ""))
	before := n.requests()
	b.produce(2, 2, time.Now())
	require.Eventually(t, func() bool { return n.requests() > before }, 5*time.Second, 5*time.Millisecond)
	b.routes.set("a", 2, time.Now().Add(time.Millisecond))
	time.Sleep(50 * time.Millisecond)
	n.set(nil)
	b.produce(2, 3, time.Now().Add(2*time.Millisecond))
	eventually(t, []string{car(2) + "/1", car(2) + "/3"}, n)
}

// Killed between the node's 200 and the commit, the relay sends again, and the
// node can tell by the id.
func TestWorker_CommitsOnlyAfter200(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.routes.set("a", 1, b.start)
	w := b.worker("a", n.URL)
	delivered, killed := make(chan struct{}), make(chan struct{})
	w.Delivered = func(string) { delivered <- struct{}{}; <-killed } // after the 200, before the commit
	since, _ := b.routes.Earliest("a")
	c, err := kgo.NewClient(append(w.KafkaOpts(since, signalsTopic), kgo.SeedBrokers(b.kafka.ListenAddrs()...))...)
	require.NoError(t, err)
	w.Kafka = c
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx) }()
	b.produce(1, 1, time.Now())
	select {
	case <-delivered:
	case <-time.After(10 * time.Second):
		t.Fatal("nothing delivered")
	}
	assert.Zero(t, committed(b, "a"))
	cancel()
	close(killed)
	<-done //nolint:errcheck // Run returns the cancellation
	c.Close()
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

// A node that breaks, or is mended, part-way through a split batch.
func TestWorker_NodeChangesItsMindMidBatch(t *testing.T) {
	for name, answer := range map[string]func(post int) bool{ // whether to refuse
		"mended": func(p int) bool { return p <= 3 },
		"breaks": func(p int) bool { return p == 1 || p > 2 && p < 30 },
	} {
		t.Run(name, func(t *testing.T) {
			shortRetryAfter(t)
			b, n := newBed(t), newFakeNode(t)
			b.routes.set("a", 1, b.start)
			b.routes.set("a", 2, b.start)
			want := map[string]bool{}
			for i := range 4 {
				for tok := uint64(1); tok <= 2; tok++ {
					b.produce(tok, float64(i), time.Now())
					want[fmt.Sprintf("%s/%d", car(tok), i)] = true
				}
			}
			n.set(func(w http.ResponseWriter, _ []string) bool {
				return answer(n.posts) && refuse(http.StatusBadRequest, "event")(w, nil)
			})
			b.run(b.worker("a", n.URL))
			require.Eventually(t, func() bool { return committed(b, "a") == 8 }, 10*time.Second, 5*time.Millisecond)
			got := map[string]bool{}
			for _, e := range n.taken() {
				got[e] = true
			}
			assert.Equal(t, want, got, "every event arrives, some twice")
		})
	}
}

func TestDin_Answers(t *testing.T) {
	ev := []Event{{Subject: "x", ID: "1", JSON: json.RawMessage(`{}`)}}
	for name, tt := range map[string]struct {
		answer http.HandlerFunc
		check  func(t *testing.T, refused map[string]*Refused, err error)
	}{
		"a day's Retry-After": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "99999999999999999999")
			w.WriteHeader(503)
		}, func(t *testing.T, _ map[string]*Refused, err error) {
			var u *Unavailable
			require.ErrorAs(t, err, &u)
			assert.GreaterOrEqual(t, u.RetryAfter, time.Duration(0))
		}},
		"an endless answer": {func(w http.ResponseWriter, r *http.Request) {
			for r.Context().Err() == nil {
				if _, err := w.Write(make([]byte, 4096)); err != nil {
					return
				}
			}
		}, func(t *testing.T, _ map[string]*Refused, err error) { assert.NoError(t, err) }},
		"a redirect is not a yes": {func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(302) },
			func(t *testing.T, _ map[string]*Refused, err error) { assert.ErrorAs(t, err, new(*Unavailable)) }},
		"204 is not a yes": {func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) },
			func(t *testing.T, _ map[string]*Refused, err error) { assert.ErrorAs(t, err, new(*Unavailable)) }},
		"a body that forges a log line": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, "bad\nlevel=error \u202e"+string(make([]byte, 5000)))
		}, func(t *testing.T, refused map[string]*Refused, err error) {
			require.NoError(t, err)
			assert.Regexp(t, `^[ -~]{1,900}$`, refused["1"].Error())
		}},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(tt.answer)
			defer srv.Close()
			d := &Din{URL: srv.URL, Client: &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
			refused, err := d.Send(t.Context(), ev)
			tt.check(t, refused, err)
		})
	}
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
	nodes["one-car"].set(refuseCar(2, "grant:not_covered"))
	nodes["relay"].set(refuse(http.StatusForbidden, "relay"))
	nodes["clock"].set(refuse(http.StatusBadRequest, "event"))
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
