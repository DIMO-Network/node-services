package deliver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"golang.org/x/time/rate"

	"github.com/DIMO-Network/node-services/internal/ingest"

	"github.com/DIMO-Network/node-services/relay/internal/metrics"
)

// reading is a record produced now about something recorded at.
func (b *bed) reading(tok uint64, speed float64, at time.Time) *kgo.Record {
	b.t.Helper()
	key := did(testContract, tok)
	h := header("1", cloudevent.TypeSignals)
	h.Subject, h.ID, h.Time = key, fmt.Sprintf("%s-%v", key, speed), at
	v, err := json.Marshal(vss.PackSignals(h, []vss.Signal{{Data: vss.SignalData{Timestamp: at, Name: "speed", ValueNumber: speed}}}))
	require.NoError(b.t, err)
	return &kgo.Record{Topic: signalsTopic, Key: []byte(key), Value: v, Timestamp: time.Now()}
}

func (b *bed) many(recs ...*kgo.Record) {
	b.t.Helper()
	require.NoError(b.t, b.prod.ProduceSync(b.t.Context(), recs...).FirstErr())
}

func (b *bed) route(node string, cars ...uint64) {
	for _, c := range cars {
		b.routes.set(node, c, b.start)
	}
}

// within asserts that the node has every event of want within d, whatever else
// it has.
func within(t *testing.T, d time.Duration, want []string, n *fakeNode) time.Duration {
	t.Helper()
	start := time.Now()
	for {
		got := map[string]bool{}
		for _, e := range n.taken() {
			got[e] = true
		}
		missing := slices.DeleteFunc(slices.Clone(want), func(e string) bool { return got[e] })
		if len(missing) == 0 {
			return time.Since(start)
		}
		if time.Since(start) > d {
			t.Fatalf("after %s %d of %d events are missing, %v among them", d, len(missing), len(want), missing[0])
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// fresh forgets what earlier runs counted for node.
func fresh(node string) { metrics.Events.DeletePartialMatch(prometheus.Labels{"node": node}) }

func result(node, r string) int {
	return int(testutil.ToFloat64(metrics.Events.WithLabelValues(node, r)))
}

// One car, or two in one batch, whose clock is wrong: nobody sends its events,
// and the healthy car's go out at once.
func TestWorker_CarsWithABadClock(t *testing.T) {
	for name, tt := range map[string]struct {
		bad []uint64
		at  time.Time
	}{
		"one in the year 2000":     {[]uint64{2}, time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)},
		"two a day ahead":          {[]uint64{2, 3}, time.Now().Add(24 * time.Hour)},
		"two more than a year ago": {[]uint64{2, 3}, time.Now().AddDate(-1, 0, -1)},
	} {
		t.Run(name, func(t *testing.T) {
			b, n := newBedOf(t, 1), newFakeNode(t)
			b.start = time.Now().AddDate(-30, 0, 0) // connected before all of it
			b.route("a", append(tt.bad, 1)...)
			n.judges(clock(0))
			fresh("a")
			w := b.worker("a", n.URL)
			w.Backoff = Backoff // the real one: 5 s at least, which nothing may wait here
			for _, c := range tt.bad {
				b.many(b.reading(c, 1, tt.at)) // a batch of only these
			}
			b.run(w)
			require.Eventually(t, func() bool { return committed(b, "a") == int64(len(tt.bad)) }, 5*time.Second, 5*time.Millisecond)
			var want []string
			for i := range 20 {
				b.many(b.reading(1, float64(i), time.Now()), b.reading(tt.bad[0], float64(100+i), tt.at))
				want = append(want, fmt.Sprintf("%s/%d", car(1), i))
			}
			took := within(t, 3*time.Second, want, n)
			t.Logf("20 healthy events in %s", took)
			assert.Len(t, n.taken(), 20)
			assert.Equal(t, 20, n.sent, "the others never reached the node")
			assert.Equal(t, len(tt.bad)+20, result("a", metrics.BadTime))
			assert.Zero(t, n.limits)
		})
	}
}

// The relay's own clock is behind: that costs nobody anything.
func TestWorker_RelayClockBehind(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1)
	n.judges(clock(0))
	w := b.worker("a", n.URL)
	w.Now = func() time.Time { return time.Now().Add(-time.Hour) }
	b.run(w)
	b.many(b.reading(1, 1, time.Now()))
	eventually(t, []string{car(1) + "/1"}, n)
}

// 20 of 100 cars have no grant, and there is a backlog of 5 events of each. The
// node is near, or not so near, and allows what din allows.
func TestWorker_ManyCarsWithoutAGrant(t *testing.T) {
	for _, rtt := range []time.Duration{5 * time.Millisecond, 20 * time.Millisecond} {
		t.Run(rtt.String(), func(t *testing.T) {
			b, n := newBed(t), newFakeNode(t)
			var without []uint64
			for c := uint64(1); c <= 100; c++ {
				b.route("a", c)
				if c%5 == 0 {
					without = append(without, c)
				}
			}
			n.judges(noGrant(without...))
			n.rtt, n.limit = rtt, rate.NewLimiter(ingest.RelayEventsPerSecond, ingest.RelayEventsBurst)
			var recs []*kgo.Record
			var want []string
			for i := range 5 {
				for c := uint64(1); c <= 100; c++ {
					recs = append(recs, b.reading(c, float64(i), time.Now()))
					if c%5 != 0 {
						want = append(want, fmt.Sprintf("%s/%d", car(c), i))
					}
				}
			}
			b.many(recs...)
			w := b.worker("a", n.URL)
			w.Backoff = Backoff
			var mu sync.Mutex
			refused := map[string]bool{}
			w.Refused = func(c string) { mu.Lock(); defer mu.Unlock(); refused[c] = true }
			b.run(w)
			// The bound counts from the first request: signing 500 events before it
			// takes this machine's time, not the node's.
			require.Eventually(t, func() bool { return n.requests() > 0 }, time.Minute, time.Millisecond)
			took := within(t, 5*time.Second, want, n)
			t.Logf("400 healthy events in %s, %d requests", took, n.requests())
			require.Eventually(t, func() bool { return committed(b, "a") == 500 }, 5*time.Second, 5*time.Millisecond)
			assert.Len(t, n.taken(), 400, "each once")
			assert.LessOrEqual(t, n.requests(), 12)
			mu.Lock()
			defer mu.Unlock()
			assert.Len(t, refused, 20)
		})
	}
}

// A node whose clock is 10 minutes behind takes what is old enough and calls the
// rest a time in the future. The rest waits, and arrives.
func TestWorker_NodeClockBehind(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1, 2, 3)
	n.judges(func(e fakeEvent) ingest.Code {
		if c := noGrant(3)(e); c != "" {
			return c // no reason to believe the rest of what the node says
		}
		return clock(-10 * time.Minute)(e)
	})
	var recs []*kgo.Record
	var old, all []string
	for i := range 20 { // one a minute for the last 20 minutes
		c := uint64(1 + i%2)
		at := time.Now().Add(30*time.Second - time.Duration(19-i)*time.Minute)
		recs = append(recs, b.reading(c, float64(i), at))
		all = append(all, fmt.Sprintf("%s/%d", car(c), i))
		if i < 14 {
			old = append(old, all[i])
		}
	}
	recs = append(recs, b.reading(3, 1, time.Now().Add(-20*time.Minute)))
	b.many(recs...)
	b.run(b.worker("a", n.URL))
	within(t, 2*time.Second, old, n)
	time.Sleep(100 * time.Millisecond)
	assert.Len(t, n.taken(), 14)
	assert.Less(t, committed(b, "a"), int64(21), "nothing that waits is finished")
	n.judges(clock(0))
	took := within(t, 2*time.Second, all, n)
	t.Logf("all 20 events %s after the clock was right", took)
	require.Eventually(t, func() bool { return committed(b, "a") == 21 }, 5*time.Second, 5*time.Millisecond)
	got := n.taken()
	for c := uint64(1); c <= 2; c++ { // each car's in order
		var mine []string
		for _, e := range got {
			if slices.Contains(all, e) && e[:len(car(c))+1] == car(c)+"/" {
				mine = append(mine, e)
			}
		}
		want := slices.DeleteFunc(slices.Clone(all), func(e string) bool { return e[:len(car(c))+1] != car(c)+"/" })
		assert.Equal(t, want, mine)
	}
}

// The org host can't say anything about one car: that car waits, and keeps its
// events; the others' go on.
func TestWorker_UncheckedCarWaitsAlone(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1, 2)
	n.judges(judgeCars(ingest.CodeUnavailable, 2))
	stop := b.run(b.worker("a", n.URL))
	var healthy, all []string
	for i := range 20 {
		b.many(b.reading(2, float64(i), time.Now()), b.reading(1, float64(i), time.Now()))
		healthy = append(healthy, fmt.Sprintf("%s/%d", car(1), i))
		all = append(all, healthy[i], fmt.Sprintf("%s/%d", car(2), i))
	}
	took := within(t, 2*time.Second, healthy, n)
	t.Logf("20 healthy events in %s", took)
	assert.Len(t, n.taken(), 20)

	// Restarted meanwhile, the relay still has them.
	stop()
	n.judges(nil)
	b.run(b.worker("a", n.URL))
	within(t, 5*time.Second, all, n)
	require.Eventually(t, func() bool { return committed(b, "a") == 40 }, 5*time.Second, 5*time.Millisecond)
}

// It doesn't wait for ever.
func TestWorker_GivesUpOnACarOnly(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	fresh("gives-up")
	b.route("gives-up", 1, 2)
	n.judges(judgeCars(ingest.CodeUnavailable, 1, 2))
	w := b.worker("gives-up", n.URL)
	var ahead atomic.Int64
	w.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	b.run(w)
	b.many(b.reading(2, 1, time.Now()))
	require.Eventually(t, func() bool { return n.requests() > 3 }, 5*time.Second, time.Millisecond)
	ahead.Store(int64(w.GiveUp - time.Minute))
	n.judges(judgeCars(ingest.CodeUnavailable, 2))
	b.many(b.reading(1, 1, time.Now().Add(w.GiveUp-time.Minute))) // by the relay's clock, now
	eventually(t, []string{car(1) + "/1"}, n)
	time.Sleep(50 * time.Millisecond)
	assert.Zero(t, result("gives-up", metrics.Unchecked), "not before Kafka does")
	ahead.Store(int64(w.GiveUp + time.Second))
	require.Eventually(t, func() bool { return committed(b, "gives-up") == 2 }, 5*time.Second, 5*time.Millisecond)
	assert.Equal(t, []string{car(1) + "/1"}, n.taken())
	assert.Equal(t, 1, result("gives-up", metrics.Unchecked))
}

// Cars that can't be checked fill the memory for what waits, however many they
// are. The rest of theirs stays in Kafka, and everybody else's goes on at once,
// also right after a restart and before the node took anything. Nothing is lost,
// and once they can be checked all of theirs arrives, in order.
func TestWorker_FullReadsOn(t *testing.T) {
	for name, cars := range map[string]int{"two": 2, "very many": 300} {
		t.Run(name, func(t *testing.T) {
			b, n := newBedOf(t, 12), newFakeNode(t)
			fresh("on")
			var bad []uint64
			for c := range uint64(cars + 6) {
				bad = append(bad, c+2)
			}
			b.route("on", append(bad, 1)...)
			n.judges(judgeCars(ingest.CodeUnavailable, bad...))
			var recs []*kgo.Record
			var late, all []string
			for i := range maxWaiting + 1000 {
				c := bad[i%cars]
				recs = append(recs, b.reading(c, float64(i), time.Now()))
				late = append(late, fmt.Sprintf("%s/%d", car(c), i))
			}
			b.many(append(recs, b.reading(1, 0, time.Now()))...)
			healthy := []string{car(1) + "/0"}
			stop := b.run(b.worker("on", n.URL))
			within(t, time.Minute, healthy, n)
			for i := range 5 {
				b.many(b.reading(1, float64(i+1), time.Now()))
				healthy = append(healthy, fmt.Sprintf("%s/%d", car(1), i+1))
				within(t, 30*time.Second, healthy, n)
			}
			// And for these there is no room at all.
			recs = nil
			for _, c := range bad[cars:] {
				recs = append(recs, b.reading(c, 1, time.Now()))
				late = append(late, car(c)+"/1")
			}
			b.many(append(recs, b.reading(1, 5, time.Now()))...) // a record sent twice, so that the healthy car is after them
			b.many(b.reading(1, 5.5, time.Now()))
			healthy = append(healthy, car(1)+"/5.5")
			within(t, 30*time.Second, healthy, n)
			before := committed(b, "on")

			stop() // its successor finds the same
			b.run(b.worker("on", n.URL))
			b.many(b.reading(1, 6, time.Now()))
			healthy = append(healthy, car(1)+"/6")
			within(t, time.Minute, healthy, n)
			assert.Equal(t, before, committed(b, "on"), "what waits keeps its place")

			n.judges(nil)
			all = append(healthy, late...)
			within(t, time.Minute, all, n)
			b.finished("on")
			assert.Zero(t, result("on", metrics.Unchecked))
			assert.Equal(t, 1, count(n.taken(), car(1)+"/6"), "what is read again is not sent again")
			last := map[string]float64{}
			seen := map[string]bool{}
			for _, e := range n.taken() {
				if seen[e] {
					assert.Contains(t, healthy, e, "only a restart sends anything twice")
					continue
				}
				seen[e] = true
				var speed float64
				c, v, _ := strings.Cut(e, "/")
				_, err := fmt.Sscan(v, &speed)
				require.NoError(t, err)
				if was, ok := last[c]; ok {
					assert.Greater(t, speed, was, "in order")
				}
				last[c] = speed
			}
		})
	}
}

func count(list []string, e string) (n int) {
	for _, x := range list {
		if x == e {
			n++
		}
	}
	return n
}

// A car has events in Kafka that there was no room for. There is room again, and
// a later event of its comes along: it stays behind them, and in Kafka too.
func TestWorker_LeftInOrder(t *testing.T) {
	w := newBed(t).worker("a", "")
	p := partition{signalsTopic, 0}
	w.leave(car(1), p, 5)
	later := Event{Subject: car(1), seq: 9, part: p, offset: 9, JSON: json.RawMessage(`{}`)}
	assert.True(t, w.waits(car(1)))
	assert.True(t, w.waitsBefore(later))
	w.setAside(later, "")
	assert.Zero(t, w.wait.events)
	first, ok := w.firstWaiting(p)
	assert.True(t, ok)
	assert.Equal(t, int64(5), first, "the group's offset stays before it")
	_, ok = w.firstWaiting(partition{signalsTopic, 1})
	assert.False(t, ok)
	// What waited in memory before is from before those, and may go.
	later.waits = time.Now()
	assert.False(t, w.waitsBefore(later))
}

// All of a car's events are still in Kafka when the node says it has no grant.
func TestWorker_LeftWithoutAGrant(t *testing.T) {
	b := newBed(t)
	b.route("a", 1)
	w := b.worker("a", "")
	w.said = rate.NewLimiter(rate.Inf, 1)
	w.leave(car(1), partition{signalsTopic, 0}, 5)
	left := w.refused([]Event{{Subject: car(1), token: 1, seq: 1}}, []ingest.Refused{{Index: 0, Code: ingest.CodeNoGrant}})
	assert.Empty(t, left)
	assert.Contains(t, w.held, car(1))
}

// Going back again before the last time was finished loses nobody's place, and
// repeats nobody's.
func TestWorker_GoesBackTwice(t *testing.T) {
	b := newBedOf(t, 1)
	w := b.worker("a", "")
	c, err := kgo.NewClient(append(w.KafkaOpts(b.start, signalsTopic), kgo.SeedBrokers(b.kafka.ListenAddrs()...))...)
	require.NoError(t, err)
	defer c.Close()
	w.Kafka = c
	p, gone := partition{signalsTopic, 0}, partition{signalsTopic, 7}
	w.mu.Lock()
	w.parts = map[partition]*position{p: {done: 100}}
	w.mu.Unlock()
	w.leave("A", p, 50)
	w.leave("A", p, 70)
	w.leave("A", gone, 5)
	require.NoError(t, w.goBack())
	assert.Equal(t, int64(50), w.parts[p].done)
	w.parts[p].done = 60 // so far
	w.leave("B", p, 58)
	require.NoError(t, w.goBack())
	assert.Equal(t, int64(58), w.parts[p].done)
	assert.Equal(t, int64(100), w.parts[p].again)
	for car, want := range map[string]map[int64]bool{
		"A": {58: true, 59: true, 60: false, 99: false, 100: false},
		"B": {57: true, 58: false, 99: false},
		"C": {58: true, 99: true, 100: false},
	} {
		for offset, dealt := range want {
			assert.Equal(t, dealt, w.dealtWith(car, p, offset), "%s %d", car, offset)
		}
	}
	assert.False(t, w.waits("A"))

	// Half of the memory is not free, but a share is: that is enough only later.
	w.leave("A", p, 40)
	w.wait.events = maxWaiting - maxWaiting/shares
	require.NoError(t, w.goBack())
	assert.True(t, w.waits("A"))
	w.Now = func() time.Time { return time.Now().Add(lessRoom) }
	w.wait.events++
	require.NoError(t, w.goBack())
	assert.True(t, w.waits("A"))
	w.wait.events--
	require.NoError(t, w.goBack())
	assert.False(t, w.waits("A"))
}

// logs hears what a Kafka client logs, while it does what it logs.
type logs func(msg string)

func (logs) Level() kgo.LogLevel                        { return kgo.LogLevelInfo }
func (f logs) Log(_ kgo.LogLevel, msg string, _ ...any) { f(msg) }

// A partition goes to another pod just when goBack sets it back. Its records may
// then be read on from past what was let go, now or when it comes back, so the
// delivery starts again.
func TestWorker_GoesBackWhileAPartitionGoes(t *testing.T) {
	p := partition{signalsTopic, 0}
	for name, tt := range map[string]struct {
		then func(parts map[partition]*position)
		want error
	}{
		"it stays":         {func(map[partition]*position) {}, nil},
		"it went":          {func(parts map[partition]*position) { delete(parts, p) }, errMoved},
		"it went and came": {func(parts map[partition]*position) { parts[p] = &position{next: -1, done: -1, committed: -1} }, errMoved},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBedOf(t, 1)
			w := b.worker("a", "")
			var moving, moved atomic.Bool
			c, err := kgo.NewClient(append(w.KafkaOpts(b.start, signalsTopic), kgo.SeedBrokers(b.kafka.ListenAddrs()...), kgo.WithLogger(logs(func(msg string) {
				if msg == "assigning partitions" && moving.CompareAndSwap(true, false) {
					w.mu.Lock()
					defer w.mu.Unlock()
					tt.then(w.parts)
					moved.Store(true)
				}
			})))...)
			require.NoError(t, err)
			defer c.CloseAllowingRebalance()
			w.Kafka = c
			b.many(b.reading(1, 1, time.Now()))
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			require.Equal(t, 1, c.PollFetches(ctx).NumRecords())
			w.mu.Lock()
			require.NotNil(t, w.parts[p])
			w.parts[p].done = 1
			w.mu.Unlock()
			w.leave(car(1), p, 0)
			moving.Store(true)
			assert.Equal(t, tt.want, w.goBack())
			assert.True(t, moved.Load(), "the client set the partition back")
		})
	}
}

// Cars that can never be checked don't keep the group's offset where it is: after
// a while they share half the memory, and lose their oldest. The healthy car's
// data arrives at once in every hour.
func TestWorker_NeverChecked(t *testing.T) {
	b, n := newBedOf(t, 2), newFakeNode(t)
	fresh("never")
	var bad []uint64
	for c := uint64(2); c < 17; c++ {
		bad = append(bad, c)
	}
	b.route("never", append(bad, 1)...)
	n.judges(judgeCars(ingest.CodeUnavailable, bad...))
	w := b.worker("never", n.URL)
	var ahead atomic.Int64
	w.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	b.run(w)
	var healthy []string
	places := []int64{}
	const hours, each = 14, 400
	for hour := range hours {
		ahead.Store(int64(time.Duration(hour) * time.Hour))
		var recs []*kgo.Record
		for i := range each {
			recs = append(recs, b.reading(bad[i%len(bad)], float64(hour*each+i), time.Now()))
		}
		b.many(append(recs, b.reading(1, float64(hour), time.Now()))...)
		healthy = append(healthy, fmt.Sprintf("%s/%d", car(1), hour))
		within(t, 10*time.Second, healthy, n)
		places = append(places, committed(b, "never"))
	}
	t.Logf("the group's place, hour by hour: %v", places)
	assert.Zero(t, places[5], "no reason yet to lose anything")
	require.Eventually(t, func() bool { return committed(b, "never") > (hours*each)/2 }, 10*time.Second, 10*time.Millisecond)
	assert.Positive(t, result("never", metrics.Unchecked))
}

// The org host fails for some cars at first, and then for all of them, for seven
// hours. The cars that waited from the start are no worse than the others: once
// the node takes nobody's, none loses its oldest.
func TestWorker_OutageThatBeginsWithSome(t *testing.T) {
	b, n := newBedOf(t, 3), newFakeNode(t)
	fresh("some")
	var cars []uint64
	for c := range uint64(20) {
		cars = append(cars, c+1)
	}
	b.route("some", cars...)
	w := b.worker("some", n.URL)
	w.wait.most = 200
	var ahead atomic.Int64
	w.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	b.run(w)
	var want []string
	each := func(at time.Duration) {
		ahead.Store(int64(at))
		var recs []*kgo.Record
		for _, c := range cars {
			recs = append(recs, b.reading(c, float64(len(want)), time.Now()))
			want = append(want, fmt.Sprintf("%s/%d", car(c), len(want)))
		}
		b.many(recs...)
		before := n.requests()
		require.Eventually(t, func() bool { return n.requests() > before+2 }, 5*time.Second, time.Millisecond)
	}
	n.judges(judgeCars(ingest.CodeUnavailable, cars[:10]...))
	for m := range 5 {
		each(time.Duration(m) * time.Minute)
	}
	require.Eventually(t, func() bool { alone, _ := w.Waiting(); return alone[metrics.WhyUnavailable] == 10 }, 5*time.Second, time.Millisecond, "for now it looks like theirs")
	n.judges(judgeCars(ingest.CodeUnavailable, cars...))
	for at := 30 * time.Minute; at <= 7*time.Hour; at += 30 * time.Minute {
		each(at)
	}
	n.judges(nil)
	within(t, 30*time.Second, want, n)
	assert.Zero(t, result("some", metrics.Unchecked))
}

// The node refuses only the later of two events of a car, and that one takes the
// last room there is. The earlier one, refused after it, still goes first.
func TestWorker_EarlierOfTwoWaitsToo(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	fresh("two")
	b.route("two", 2)
	turn := 0
	n.judges(func(e fakeEvent) ingest.Code {
		if turn++; turn == 2 || turn == 3 { // of the first request the later one, then the earlier one
			return ingest.CodeTimeAhead
		}
		return ""
	})
	b.many(b.reading(2, 1, time.Now()), b.reading(2, 2, time.Now()))
	w := b.worker("two", n.URL)
	w.wait.most = 1
	b.run(w)
	b.finished("two")
	assert.Equal(t, []string{car(2) + "/1", car(2) + "/2"}, n.taken())
}

// A partition goes to another pod and comes back while records of it are in hand.
// It goes on from the commit then: what waited of it was let go, and is not behind
// the records in hand.
func TestWorker_PartitionGoneAndBack(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	b.route("back", 1)
	w := b.worker("back", n.URL)
	p, theirs := partition{signalsTopic, 0}, map[string][]int32{signalsTopic: {0}}
	first, second := b.reading(1, 1, time.Now()), b.reading(1, 2, time.Now())
	first.Topic, first.Offset, second.Topic, second.Offset = p.topic, 0, p.topic, 1
	read := func(recs ...*kgo.Record) {
		w.count(kgo.Fetches{{Topics: []kgo.FetchTopic{{Topic: p.topic, Partitions: []kgo.FetchPartition{{Partition: p.id, Records: recs}}}}}})
	}
	w.assigned(theirs)
	w.goesOn(p, 0)
	read(first)
	batch, _, err := w.batch([]*kgo.Record{first})
	require.NoError(t, err)
	w.setAside(batch[0], ingest.CodeUnavailable)
	w.finish([]*kgo.Record{first})
	require.EqualValues(t, 1, w.parts[p].done)

	read(second)
	w.lost(theirs)
	require.NoError(t, w.retry(t.Context()))
	require.Empty(t, w.wait.cars, "the other pod's now")
	w.assigned(theirs)
	w.goesOn(p, 0)
	w.finish([]*kgo.Record{second})
	assert.EqualValues(t, 0, w.parts[p].done)
	read(first, second)
	w.finish([]*kgo.Record{first, second})
	assert.EqualValues(t, 2, w.parts[p].done)
}

// An event in hand is sent only as long as its token is the car that it says, and
// only a token of the chain the relay is for is a car at all.
func TestWorker_WhoseEvent(t *testing.T) {
	b := newBedOf(t, 1)
	b.route("whose", 1)
	w := b.worker("whose", "http://127.0.0.1:1")
	w.assigned(map[string][]int32{signalsTopic: {0}})
	e := Event{Subject: car(1), token: 1, oldest: time.Now(), part: partition{signalsTopic, 0}}
	assert.Len(t, w.stillOurs([]Event{e}), 1)
	e.Subject = car(2)
	assert.Empty(t, w.stillOurs([]Event{e}))

	_, ok := w.tokenID(did(testContract, 1))
	assert.True(t, ok)
	_, ok = w.tokenID(strings.Replace(did(testContract, 1), ":137:", ":80002:", 1))
	assert.False(t, ok)
}

// Going back in Kafka for one car's events counts nothing of the others' again.
func TestWorker_ReadAgainCountsOnce(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	fresh("once")
	b.route("once", 1, 2, 3)
	n.judges(func(e fakeEvent) ingest.Code {
		return map[string]ingest.Code{car(2): ingest.CodeUnavailable, car(3): ingest.CodeNoGrant}[e.Subject]
	})
	early := b.reading(1, 0, b.start.Add(-time.Minute))
	early.Timestamp = b.start.Add(-time.Minute)
	b.many(b.reading(2, 1, time.Now()), b.reading(2, 2, time.Now()), early, b.reading(3, 1, time.Now()))
	w := b.worker("once", n.URL)
	w.wait.most = 1
	b.run(w)
	require.Eventually(t, func() bool { return result("once", metrics.NoGrant) == 1 }, 5*time.Second, time.Millisecond)
	b.many(b.reading(3, 2, time.Now())) // while it is left out
	require.Eventually(t, func() bool { return result("once", metrics.NoGrant) == 2 }, 5*time.Second, time.Millisecond)
	n.judges(nil)
	b.many(b.reading(1, 1, time.Now()))
	eventually(t, []string{car(2) + "/1", car(1) + "/1", car(2) + "/2"}, n)
	b.finished("once")
	assert.Equal(t, 1, result("once", metrics.TooEarly))
	assert.Equal(t, 2, result("once", metrics.NoGrant))
}

// The first of a waiting car's events is given up while it is sent. That says
// nothing about the next one: the car goes on waiting from when it began.
func TestWorker_GivenUpIsNotTaken(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	b.route("a", 1, 2)
	n.judges(judgeCars(ingest.CodeUnavailable, 2))
	w := b.worker("a", n.URL)
	w.pace, w.said = rate.NewLimiter(rate.Inf, 1), rate.NewLimiter(rate.Inf, 1)
	w.assigned(map[string][]int32{signalsTopic: {0}})
	for seq := range uint64(3) {
		w.setAside(Event{Subject: car(2), token: 2, seq: seq + 1, ID: fmt.Sprint(seq), JSON: json.RawMessage(`{"id":"` + fmt.Sprint(seq) + `","subject":"` + car(2) + `","data":{"signals":[{"value":1}]}}`),
			part: partition{signalsTopic, 0}, oldest: time.Now()}, ingest.CodeUnavailable)
	}
	since := w.wait.cars[car(2)].since
	w.wait.cars[car(2)].events[0].waits = time.Now().Add(-w.GiveUp)
	w.wait.next = time.Now()
	require.NoError(t, w.retry(t.Context()))
	assert.Equal(t, 1, n.requests(), "the rest of the queue is not sent")
	require.Len(t, w.wait.cars[car(2)].events, 2)
	assert.Equal(t, since, w.wait.cars[car(2)].since)
}

// One car can't be checked and the other is fine: the node is not behind, a gauge
// counts the car, and the log names it and says why.
func TestWorker_SaysWhoWaits(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	b.route("a", 1, 2)
	n.judges(judgeCars(ingest.CodeUnavailable, 2))
	w := b.worker("a", n.URL)
	var ahead atomic.Int64
	w.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	var logged lockedBuffer
	w.Log = slog.New(slog.NewTextHandler(&logged, nil))
	b.run(w)
	old := b.reading(2, 0, time.Now())
	old.Timestamp = time.Now().Add(-49 * time.Minute)
	b.many(old)
	require.Eventually(t, func() bool { return n.requests() > 2 }, 5*time.Second, time.Millisecond)
	assert.WithinDuration(t, time.Now().Add(-49*time.Minute), w.OldestUnsent(), time.Minute, "as far as anybody can tell the node is behind")
	b.many(b.reading(1, 0, time.Now()))
	within(t, 5*time.Second, []string{car(1) + "/0"}, n)
	require.Eventually(t, func() bool { return w.OldestUnsent().IsZero() }, 5*time.Second, time.Millisecond)
	vehicles, events := w.Waiting()
	assert.Empty(t, vehicles, "not yet")
	assert.Equal(t, 1, events)
	ahead.Store(int64(proof))
	b.many(b.reading(1, 1, time.Now()))
	require.Eventually(t, func() bool { vehicles, _ := w.Waiting(); return vehicles[metrics.WhyUnavailable] == 1 }, 5*time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return strings.Contains(logged.String(), "vehicle="+car(2)+" why=unavailable") }, 5*time.Second, time.Millisecond)
	before := n.requests()
	require.Eventually(t, func() bool { return n.requests() > before+5 }, 5*time.Second, time.Millisecond)
	assert.Equal(t, 1, strings.Count(logged.String(), "node_takes_others=true"), "once")
	assert.NotContains(t, logged.String(), "vehicle="+car(1))
	n.judges(nil)
	require.Eventually(t, func() bool { v, e := w.Waiting(); return len(v) == 0 && e == 0 }, 5*time.Second, time.Millisecond)

	// Nobody's are taken: that is said too, and counted as the node's.
	n.judges(judgeCars("new", 1, 2))
	b.many(b.reading(1, 2, time.Now()))
	require.Eventually(t, func() bool { _, e := w.Waiting(); return e == 1 }, 5*time.Second, time.Millisecond)
	assert.NotContains(t, logged.String(), "why=new")
	ahead.Store(int64(2 * proof))
	require.Eventually(t, func() bool { return strings.Contains(logged.String(), "vehicle="+car(1)+" why=new") }, 5*time.Second, time.Millisecond)
	assert.Equal(t, 1, strings.Count(logged.String(), "vehicle="+car(1)))
	vehicles, _ = w.Waiting()
	assert.Empty(t, vehicles)
	assert.False(t, w.OldestUnsent().IsZero())
	ahead.Store(int64(3 * proof))
	n.judges(judgeCars("new", 1))
	b.many(b.reading(2, 1, time.Now()))
	require.Eventually(t, func() bool { vehicles, _ := w.Waiting(); return vehicles[metrics.WhyOther] == 1 && len(vehicles) == 1 }, 5*time.Second, time.Millisecond, "the node chooses its words, and they make no labels")
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// One car whose events are always a little too early for a node with a slow clock,
// and many: it keeps its share, and holds nobody up.
func TestWorker_AheadOfTheNode(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	b.route("a", 1, 2)
	n.judges(judgeCars(ingest.CodeTimeAhead, 2))
	w := b.worker("a", n.URL)
	var ahead atomic.Int64
	w.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	b.run(w)
	b.many(b.reading(2, -1, time.Now()))
	require.Eventually(t, func() bool { return n.requests() > 1 }, 5*time.Second, time.Millisecond)
	ahead.Store(int64(proof))
	b.many(b.reading(1, 0, time.Now()))
	want := []string{car(1) + "/0"}
	within(t, 5*time.Second, want, n)
	for i := range 10 {
		var recs []*kgo.Record
		for j := range maxWaiting / 4 {
			recs = append(recs, b.reading(2, float64(1000*i+j), time.Now()))
		}
		b.many(append(recs, b.reading(1, float64(i+1), time.Now()))...)
		want = append(want, fmt.Sprintf("%s/%d", car(1), i+1))
	}
	within(t, time.Minute, want, n)
}

// What shows then that the node takes others' is an event it already has, but
// never one of a car that was withdrawn.
func TestWorker_TooManyWaiting_Withdrawn(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1, 2)
	n.judges(judgeCars(ingest.CodeUnavailable, 2))
	b.run(b.worker("a", n.URL))
	b.many(b.reading(1, 0, time.Now()))
	within(t, 5*time.Second, []string{car(1) + "/0"}, n)
	b.routes.drop("a", 1)
	var after atomic.Int32
	n.mu.Lock()
	n.batch = func(events []fakeEvent, _ int) {
		if vehiclesOf(events)[car(1)] {
			after.Add(1)
		}
	}
	n.mu.Unlock()
	var recs []*kgo.Record
	for i := range maxWaiting + 1 {
		recs = append(recs, b.reading(2, float64(i), time.Now()))
	}
	b.many(recs...)
	before := n.requests()
	require.Eventually(t, func() bool { return n.requests() > before+30 }, time.Minute, time.Millisecond) // signing 2,000 events takes its time
	assert.Zero(t, after.Load())
	assert.Len(t, n.taken(), 1)
}

// One event may be larger than a car's share. It is not given up for that, but the
// one before it is.
func TestWorker_OneLargeEventWaits(t *testing.T) {
	w := newBed(t).worker("large", "")
	fresh("large")
	w.said = rate.NewLimiter(rate.Inf, 1)
	large := func(seq uint64) Event {
		return Event{Subject: car(1), seq: seq, JSON: make([]byte, maxWaitingBytes/shares+1)}
	}
	w.setAside(large(1), ingest.CodeUnavailable)
	w.wait.cars[car(1)].others = time.Now().Add(time.Hour)
	w.giveUp(car(1))
	assert.Equal(t, 1, w.wait.events)
	w.setAside(large(2), ingest.CodeUnavailable)
	require.Len(t, w.wait.cars[car(1)].events, 1)
	assert.Equal(t, uint64(2), w.wait.cars[car(1)].events[0].seq)
	assert.Equal(t, 1, result("large", metrics.Unchecked))
	w.forget(car(1))
	assert.Zero(t, w.wait.events+w.wait.bytes)
}

// How far a node is behind is counted from when Kafka got the record: a late
// upload that waits is no older than that.
func TestWorker_OldestIsKafkas(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.start = time.Now().AddDate(0, 0, -30)
	b.route("a", 1)
	n.judges(judgeCars(ingest.CodeUnavailable, 1))
	w := b.worker("a", n.URL)
	b.many(b.reading(1, 1, time.Now().AddDate(0, 0, -10)))
	b.run(w)
	require.Eventually(t, func() bool { return n.requests() > 3 }, 5*time.Second, time.Millisecond)
	assert.WithinDuration(t, time.Now(), w.OldestUnsent(), time.Minute)
}

// The node says no to everything, and not why: nothing is dropped, whatever is
// in the batch twice.
func TestWorker_BrokenNodeKeepsBacklog(t *testing.T) {
	for _, dup := range []bool{false, true} {
		b, n := newBedOf(t, 1), newFakeNode(t)
		shortRetryAfter(t)
		b.route("a", 1, 2)
		var recs []*kgo.Record
		var want []string
		for i := range 20 {
			recs = append(recs, b.reading(uint64(1+i%2), float64(i), time.Now()))
			want = append(want, fmt.Sprintf("%s/%d", car(uint64(1+i%2)), i))
		}
		if dup {
			recs = append(recs, recs[0], recs[1])
			for _, r := range recs[20:] {
				again := *r
				recs = append(recs[:20], &again)
			}
		}
		b.many(recs...)
		n.set(refuse(http.StatusBadRequest, "event"))
		b.run(b.worker("a", n.URL))
		require.Eventually(t, func() bool { return n.requests() > 45 }, 10*time.Second, time.Millisecond)
		assert.Zero(t, committed(b, "a"))
		n.set(nil)
		within(t, 5*time.Second, want, n)
		require.Eventually(t, func() bool { return committed(b, "a") == int64(len(recs)) }, 5*time.Second, 5*time.Millisecond)
	}
}

func TestWorker_DuplicatesAreSentOnce(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	fresh("twice")
	b.route("twice", 1, 2)
	r, again := b.reading(1, 1, time.Now()), b.reading(1, 1, time.Now())
	b.many(r, again, b.reading(2, 1, time.Now()))
	b.run(b.worker("twice", n.URL))
	within(t, 2*time.Second, []string{car(1) + "/1", car(2) + "/1"}, n)
	require.Eventually(t, func() bool { return committed(b, "twice") == 3 }, 5*time.Second, 5*time.Millisecond)
	assert.Len(t, n.taken(), 2)
	assert.Equal(t, 1, result("twice", metrics.Duplicate))
}

// The node calls one event malformed, for good. It waits like any other, and its
// car's later ones behind it, until its time is up: then it is dropped alone.
func TestWorker_MalformedWaits(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	fresh("malformed")
	b.route("malformed", 1, 2)
	n.judges(func(e fakeEvent) ingest.Code {
		if e.String() == car(1)+"/1" {
			return ingest.CodeMalformed
		}
		return ""
	})
	b.many(b.reading(1, 0, time.Now()), b.reading(1, 1, time.Now()), b.reading(2, 1, time.Now()))
	w := b.worker("malformed", n.URL)
	var ahead atomic.Int64
	w.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	b.run(w)
	eventually(t, []string{car(1) + "/0", car(2) + "/1"}, n)
	ahead.Store(int64(w.GiveUp - time.Minute))
	b.many(b.reading(1, 2, time.Now()), b.reading(1, 3, time.Now()))
	time.Sleep(50 * time.Millisecond)
	assert.Len(t, n.taken(), 2)
	ahead.Store(int64(w.GiveUp))
	eventually(t, []string{car(1) + "/0", car(2) + "/1", car(1) + "/2", car(1) + "/3"}, n)
	b.finished("malformed")
	assert.Equal(t, 1, result("malformed", metrics.Unchecked))
}

// A bad build calls everything malformed, or something no relay knows. Nothing is
// lost, and all of it arrives once that is mended.
func TestWorker_BadBuildKeepsBacklog(t *testing.T) {
	for _, code := range []ingest.Code{ingest.CodeMalformed, "new-in-2028"} {
		b, n := newBed(t), newFakeNode(t)
		fresh("bad-build")
		b.route("bad-build", 1, 2, 3, 4)
		n.judges(judgeCars(code, 1, 2, 3, 4))
		var recs []*kgo.Record
		var want []string
		for i := range 20 {
			recs = append(recs, b.reading(uint64(1+i%4), float64(i), time.Now()))
			want = append(want, fmt.Sprintf("%s/%d", car(uint64(1+i%4)), i))
		}
		b.many(recs...)
		b.run(b.worker("bad-build", n.URL))
		require.Eventually(t, func() bool { return n.requests() > 5 }, 5*time.Second, time.Millisecond)
		assert.Zero(t, committed(b, "bad-build"))
		n.judges(nil)
		eventually(t, want, n)
		b.finished("bad-build")
		assert.Zero(t, result("bad-build", metrics.Unchecked))
	}
}

// The node takes only what is younger than a day. Waiting makes nothing younger,
// so an event it calls too old is dropped, and its car's others go on.
func TestWorker_TooOldForTheNode(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	fresh("a-day")
	b.start = time.Now().AddDate(0, 0, -30)
	b.route("a-day", 1, 2)
	n.judges(func(e fakeEvent) ingest.Code {
		return ingest.TimeCodeWithin(e.Time, time.Now(), 24*time.Hour, ingest.TimeSkew)
	})
	b.many(b.reading(1, 0, time.Now().Add(-48*time.Hour)), b.reading(1, 1, time.Now()), b.reading(2, 1, time.Now()))
	b.run(b.worker("a-day", n.URL))
	eventually(t, []string{car(1) + "/1", car(2) + "/1"}, n)
	b.finished("a-day")
	assert.Equal(t, 1, result("a-day", metrics.BadTime))
	assert.Equal(t, 2, n.requests())
}

// A 429 half-way loses nothing that was settled, and is waited out as asked.
func TestWorker_RateLimitedMidBatch(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	b.route("a", 1, 2, 3)
	n.judges(noGrant(2))
	n.limit = rate.NewLimiter(3, 3)
	b.many(b.reading(1, 1, time.Now()), b.reading(2, 1, time.Now()), b.reading(3, 1, time.Now()))
	w := b.worker("a", n.URL)
	var delays atomic.Int32
	w.Backoff = func(int) time.Duration { delays.Add(1); return time.Millisecond }
	b.run(w)
	eventually(t, []string{car(1) + "/1", car(3) + "/1"}, n)
	assert.Equal(t, 1, n.limits, "it waited the second it was asked for")
	assert.Equal(t, 3, n.requests(), "all three, the 429 and the two left")
}

func TestWorker_GrantHold(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	b.route("a", 1, 2)
	n.judges(noGrant(2))
	w := b.worker("a", n.URL)
	var ahead atomic.Int64
	w.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	var mu sync.Mutex
	var refused, delivered []string
	w.Refused = func(v string) { mu.Lock(); defer mu.Unlock(); refused = append(refused, v) }
	w.Delivered = func(v string) { mu.Lock(); defer mu.Unlock(); delivered = append(delivered, v) }
	b.many(b.reading(1, 1, time.Now()), b.reading(2, 1, time.Now()))
	b.run(w)
	eventually(t, []string{car(1) + "/1"}, n)
	require.Eventually(t, func() bool { return committed(b, "a") == 2 }, 5*time.Second, 5*time.Millisecond)

	// Held: its events don't reach the node at all.
	posts := n.requests()
	b.many(b.reading(2, 2, time.Now()))
	require.Eventually(t, func() bool { return committed(b, "a") == 3 }, 5*time.Second, 5*time.Millisecond)
	assert.Equal(t, posts, n.requests())

	n.judges(nil)
	ahead.Store(int64(w.GrantHold + time.Second))
	b.many(b.reading(2, 3, time.Now()))
	eventually(t, []string{car(1) + "/1", car(2) + "/3"}, n)
	// The worker hears of it only once it has read the node's answer.
	require.Eventually(t, func() bool { mu.Lock(); defer mu.Unlock(); return slices.Contains(delivered, car(2)) }, 5*time.Second, 5*time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{car(2)}, refused)
}

// Connecting again, now with a grant, ends the hold. The node remembers for a
// while that there was none, and that costs nothing either.
func TestWorker_ReconnectEndsTheHold(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1)
	n.judges(noGrant(1))
	b.run(b.worker("a", n.URL))
	b.many(b.reading(1, 1, time.Now()))
	require.Eventually(t, func() bool { return committed(b, "a") == 1 }, 5*time.Second, time.Millisecond)
	b.routes.set("a", 1, time.Now())
	time.Sleep(5 * time.Millisecond)
	before := n.requests()
	b.many(b.reading(1, 2, time.Now()))
	require.Eventually(t, func() bool { return n.requests() > before+1 }, 5*time.Second, time.Millisecond)
	n.judges(nil)
	b.many(b.reading(1, 3, time.Now()))
	eventually(t, []string{car(1) + "/2", car(1) + "/3"}, n)
	assert.Equal(t, []string{car(1) + "/2", car(1) + "/3"}, n.taken())
}

// The same when the relay had not written the refusal down yet, so that the choice
// counts from where it did. What was recorded in between is late, and goes too.
func TestWorker_ReconnectRightAfterARefusal(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1)
	n.judges(noGrant(1))
	b.run(b.worker("a", n.URL))
	between := time.Now()
	b.many(b.reading(1, 1, time.Now()))
	require.Eventually(t, func() bool { return committed(b, "a") == 1 }, 5*time.Second, time.Millisecond)
	time.Sleep(5 * time.Millisecond)
	b.routes.connected("a", 1, time.Now())
	before := n.requests()
	b.many(b.reading(1, 2, between))
	// The node goes on saying so from memory for some seconds.
	require.Eventually(t, func() bool { return n.requests() > before+1 }, 5*time.Second, time.Millisecond)
	n.judges(nil)
	b.many(b.reading(1, 3, time.Now()))
	eventually(t, []string{car(1) + "/2", car(1) + "/3"}, n)
}

// Only a car's first event can't be taken: the later ones don't overtake it.
func TestWorker_WaitsInOrder(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	b.route("a", 1, 2)
	n.judges(func(e fakeEvent) ingest.Code {
		if e.String() == car(1)+"/0" {
			return ingest.CodeUnavailable
		}
		return ""
	})
	b.many(b.reading(1, 0, time.Now()), b.reading(1, 1, time.Now()), b.reading(2, 0, time.Now()), b.reading(1, 2, time.Now()))
	b.run(b.worker("a", n.URL))
	eventually(t, []string{car(2) + "/0"}, n)
	b.many(b.reading(1, 3, time.Now()))
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, []string{car(2) + "/0"}, n.taken())
	n.judges(nil)
	b.finished("a")
	assert.Equal(t, []string{car(2) + "/0", car(1) + "/0", car(1) + "/1", car(1) + "/2", car(1) + "/3"}, n.taken())
}

// Withdrawn while the node makes the relay take a batch apart: the next request
// already leaves the car out.
func TestWorker_WithdrawnMidBatch(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	b.route("a", 1, 2)
	var after atomic.Int32
	gone := false // under n's lock
	n.set(refuse(http.StatusBadRequest, "event"))
	n.batch = func(events []fakeEvent, _ int) {
		if gone && vehiclesOf(events)[car(1)] {
			after.Add(1)
		}
	}
	var recs []*kgo.Record
	for i := range 200 {
		recs = append(recs, b.reading(uint64(1+i%2), float64(i), time.Now()))
	}
	b.many(recs...)
	b.run(b.worker("a", n.URL))
	require.Eventually(t, func() bool { return n.requests() > 1 }, 5*time.Second, time.Millisecond)
	n.during(t, func() { b.routes.drop("a", 1); gone = true })
	before := n.requests()
	require.Eventually(t, func() bool { return n.requests() > before+20 }, 5*time.Second, time.Millisecond)
	assert.Zero(t, after.Load())
}

// ---- What is from before the connection stays here.

// The start of a new group hides the past by itself, so each of these commits an
// offset before it first.
func (b *bed) oldGroup(w *Worker, n *fakeNode, cars ...uint64) {
	b.t.Helper()
	b.route(w.NodeID, 99)
	var recs []*kgo.Record
	for _, c := range cars { // in each car's partition
		recs = append(recs, b.reading(c, -1, time.Now()))
	}
	b.many(append(recs, b.reading(99, 0, time.Now()))...)
	b.run(w)
	b.finished(w.NodeID)
	assert.NotContains(b.t, n.taken(), car(1)+"/-1")
}

// finished waits until node's group has dealt with every record there is.
func (b *bed) finished(node string) {
	b.t.Helper()
	ends, err := kadm.NewClient(b.prod).ListEndOffsets(b.t.Context(), signalsTopic)
	require.NoError(b.t, err)
	var all int64
	ends.Each(func(o kadm.ListedOffset) { all += o.Offset })
	require.Eventually(b.t, func() bool { return committed(b, node) == all }, 5*time.Second, 5*time.Millisecond)
}

// Recorded before, and only uploaded after.
func TestWorker_UploadedLater(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	w := b.worker("later", n.URL)
	b.oldGroup(w, n, 1)
	since := time.Now().Add(-time.Minute)
	b.routes.set("later", 1, since)
	b.many(
		b.reading(1, 1, time.Now().Add(-48*time.Hour)),
		b.reading(1, 2, since.Add(-time.Millisecond)),
		b.reading(1, 3, time.Time{}), // no usable time
		b.reading(1, 4, since.Add(time.Millisecond)),
	)
	b.finished("later")
	assert.Equal(t, []string{car(99) + "/0", car(1) + "/4"}, n.taken())
}

// Sold: what the seller drove goes to neither the seller's node nor the buyer's,
// however late the car uploads it.
func TestWorker_FormerOwnersTrips(t *testing.T) {
	b := newBed(t)
	seller, buyer := newFakeNode(t), newFakeNode(t)
	ws, wb := b.worker("seller", seller.URL), b.worker("buyer", buyer.URL)
	b.oldGroup(ws, seller, 1)
	b.oldGroup(wb, buyer, 1)
	b.routes.set("seller", 1, time.Now().Add(-time.Hour))
	b.many(b.reading(1, 1, time.Now().Add(-30*time.Minute)))
	within(t, 5*time.Second, []string{car(1) + "/1"}, seller)

	b.routes.drop("seller", 1)
	sold := time.Now()
	b.many(b.reading(1, 2, time.Now())) // between the two connections
	time.Sleep(5 * time.Millisecond)
	b.routes.set("buyer", 1, time.Now())
	time.Sleep(2 * time.Millisecond) // Kafka's times are whole milliseconds
	b.many(b.reading(1, 3, sold.Add(-10*time.Minute)), b.reading(1, 4, time.Now()))
	within(t, 5*time.Second, []string{car(1) + "/4"}, buyer)
	b.finished("seller")
	b.finished("buyer")
	assert.NotContains(t, buyer.taken(), car(1)+"/1")
	assert.NotContains(t, buyer.taken(), car(1)+"/2")
	assert.NotContains(t, buyer.taken(), car(1)+"/3")
	assert.NotContains(t, seller.taken(), car(1)+"/2")
	assert.NotContains(t, seller.taken(), car(1)+"/3")
}

// A record that reached Kafka before the connection isn't sent either, whatever
// its own time says.
func TestWorker_ProducedBefore(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	w := b.worker("a", n.URL)
	b.oldGroup(w, n, 1)
	since := time.Now()
	b.routes.set("a", 1, since)
	time.Sleep(2 * time.Millisecond) // Kafka's times are whole milliseconds
	early := b.reading(1, 1, since.Add(time.Minute))
	early.Timestamp = since.Add(-time.Second)
	b.many(early, b.reading(1, 2, since.Add(time.Second)))
	eventually(t, []string{car(99) + "/0", car(1) + "/2"}, n)
}

// Connected anew while a backlog waits: what is already signed and older than the
// new connection stays here.
func TestWorker_ReconnectDuringAnOutage(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1)
	n.set(refuse(http.StatusServiceUnavailable, ""))
	// Its header is new, but one of its readings is not.
	mixed := b.reading(1, 1, time.Now())
	h := header("1", cloudevent.TypeSignals)
	h.Subject, h.Time = did(testContract, 1), time.Now().Add(time.Minute)
	v, err := json.Marshal(vss.PackSignals(h, []vss.Signal{
		{Data: vss.SignalData{Timestamp: time.Now().Add(-time.Minute), Name: "speed", ValueNumber: 1}},
		{Data: vss.SignalData{Timestamp: time.Now().Add(time.Minute), Name: "speed", ValueNumber: 2}},
	}))
	require.NoError(t, err)
	mixed.Value = v
	b.many(mixed)
	b.run(b.worker("a", n.URL))
	n.during(t, func() { b.routes.set("a", 1, time.Now()) })
	n.set(nil)
	require.Eventually(t, func() bool { return committed(b, "a") == 1 }, 5*time.Second, 5*time.Millisecond)
	assert.Empty(t, n.taken())
}

func TestTranslate_OnlySince(t *testing.T) {
	w := newBed(t).worker("a", "")
	since := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return since.Add(d) }
	signals := func(header time.Time, times ...time.Time) []byte {
		h := hdr(header, cloudevent.TypeSignals)
		var in []vss.Signal
		for i, at := range times {
			in = append(in, vss.Signal{Data: vss.SignalData{Timestamp: at, Name: "speed", ValueNumber: float64(i)}})
		}
		b, err := json.Marshal(vss.PackSignals(h, in))
		require.NoError(t, err)
		return b
	}
	events := func(header time.Time, times ...time.Time) []byte {
		h := hdr(header, cloudevent.TypeEvents)
		var in []vss.Event
		for i, at := range times {
			in = append(in, vss.Event{Data: vss.EventData{Timestamp: at, Name: fmt.Sprint(i)}})
		}
		b, err := json.Marshal(vss.PackEvents(h, in))
		require.NoError(t, err)
		return b
	}
	for name, make := range map[string]func(time.Time, ...time.Time) []byte{"signals": signals, "events": events} {
		t.Run(name, func(t *testing.T) {
			kept := func(record []byte) (int, time.Time, error) {
				_, data, oldest, err := Translate(w.Defs, testRelay, car(1), since, record)
				var out struct{ Signals, Events []json.RawMessage }
				if err == nil {
					require.NoError(t, json.Unmarshal(data, &out))
				}
				return len(out.Signals) + len(out.Events), oldest, err
			}
			n, oldest, err := kept(make(at(5), at(0), at(-1), at(3), time.Time{}))
			require.NoError(t, err)
			assert.Equal(t, 2, n, "at since, and after")
			assert.Equal(t, at(0), oldest)
			for _, r := range [][]byte{make(at(5), at(-1), time.Time{}), make(at(-1), at(5))} {
				_, _, err = kept(r)
				assert.ErrorIs(t, err, errBefore)
			}
			_, _, err = kept(make(time.Time{}, at(5)))
			assert.Error(t, err)
		})
	}
}

func hdr(at time.Time, typ string) cloudevent.CloudEventHeader {
	h := header("1", typ)
	h.Time = at
	return h
}

// ---- One request.

func TestDin_Answers(t *testing.T) {
	ev := []Event{{Subject: "x", ID: "1", JSON: json.RawMessage(`{}`)}, {Subject: "y", ID: "2", JSON: json.RawMessage(`{}`)}, {Subject: "x", ID: "3", JSON: json.RawMessage(`{}`)}}
	text := func(status int, header, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("X-Dimo-Refusal", header)
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	listed := func(status int, header, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", ingest.RefusalsType)
			text(status, header, body)(w, r)
		}
	}
	unavailable := func(relay bool) func(*testing.T, []ingest.Refused, error) {
		return func(t *testing.T, _ []ingest.Refused, err error) {
			var u *Unavailable
			require.ErrorAs(t, err, &u)
			assert.Equal(t, relay, u.Relay)
		}
	}
	unnamed := func(t *testing.T, _ []ingest.Refused, err error) { assert.ErrorAs(t, err, new(*Unnamed)) }
	refuses := func(want ...ingest.Refused) func(*testing.T, []ingest.Refused, error) {
		return func(t *testing.T, got []ingest.Refused, err error) {
			require.NoError(t, err)
			assert.Equal(t, want, got)
		}
	}
	for name, tt := range map[string]struct {
		answer http.HandlerFunc
		check  func(t *testing.T, refused []ingest.Refused, err error)
	}{
		"yes": {text(200, "", ""), refuses()},
		"an endless yes": {func(w http.ResponseWriter, r *http.Request) {
			for r.Context().Err() == nil {
				if _, err := w.Write(make([]byte, 4096)); err != nil {
					return
				}
			}
		}, refuses()},
		"a redirect is not a yes": {text(302, "", ""), unavailable(false)},
		"204 is not a yes":        {text(204, "", ""), unavailable(false)},
		"the relay":               {text(403, "relay", "event 0 (1): x"), unavailable(true)},
		"a signature, listed":     {listed(403, "signature", `{"refused":[{"index":0,"id":"1","code":"signature"}]}`), unavailable(true)},
		"a proxy's 403":           {text(403, "", "no"), unavailable(true)},
		"a list": {listed(403, "grant:not_covered", `{"message":"m","refused":[{"index":0,"id":"1","code":"no-grant"},{"index":1,"id":"2","code":"unavailable"}]}`),
			refuses(ingest.Refused{Index: 0, ID: "1", Code: ingest.CodeNoGrant}, ingest.Refused{Index: 1, ID: "2", Code: ingest.CodeUnavailable})},
		"a list with a 503":      {listed(503, "", `{"refused":[{"index":1,"id":"2","code":"unavailable"}]}`), refuses(ingest.Refused{Index: 1, ID: "2", Code: ingest.CodeUnavailable})},
		"a list with a 500":      {listed(500, "", `{"refused":[{"index":0,"id":"1","code":"new"}]}`), refuses(ingest.Refused{Index: 0, ID: "1", Code: "new"})},
		"a list with a yes":      {listed(200, "", `{"refused":[{"index":0,"id":"1","code":"malformed"}]}`), refuses()},
		"a list with a 202":      {listed(202, "", `{"refused":[{"index":0,"id":"1","code":"malformed"}]}`), unavailable(false)},
		"a list that isn't ours": {listed(400, "event", `{"refused":[{"index":0,"id":"2","code":"malformed"},{"index":9,"id":"1","code":"malformed"},{"index":-1,"id":"1","code":"malformed"},{"index":2,"id":"3","code":""}]}`), unnamed},
		"one event twice in it": {listed(400, "event", `{"refused":[{"index":0,"id":"1","code":"malformed"},{"index":0,"id":"1","code":"no-grant"}]}`),
			refuses(ingest.Refused{Index: 0, ID: "1", Code: ingest.CodeMalformed})},
		"a broken list":       {listed(400, "event", `{"refused":[{"ind`), unnamed},
		"an endless list":     {listed(400, "event", `{"message":"`+string(make([]byte, ingest.MaxAnswerBytes))), unnamed},
		"no list, but a name": {text(400, "event", "event 1 (2): validation: unsupported type"), unnamed},
		"nameless":            {text(400, "event", "no"), unnamed},
		"too large":           {text(413, "", "payload too large"), unnamed},
		"a body that forges a log line": {text(400, "event", "bad\nlevel=error \u202e"+string(make([]byte, 5000))), func(t *testing.T, _ []ingest.Refused, err error) {
			assert.Regexp(t, `^[ -~]{1,900}$`, err.Error())
		}},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(tt.answer)
			defer srv.Close()
			d := &Din{URL: srv.URL, Client: &http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
			refused, err := d.Post(t.Context(), ev)
			tt.check(t, refused, err)
		})
	}
}

func TestRetryAfter(t *testing.T) {
	for v, want := range map[string]time.Duration{"": 0, "x": 0, "-1": 0, "0": time.Second, "1": time.Second, "7": 7 * time.Second, "60": time.Minute, "61": time.Minute,
		"99999999999999999999": time.Minute, "Wed, 21 Oct 2026 07:28:00 GMT": 0} {
		assert.Equal(t, want, retryAfter(v), v)
	}
}
