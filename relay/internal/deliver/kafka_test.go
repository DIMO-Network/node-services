package deliver

import (
	"bytes"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/DIMO-Network/node-services/internal/ingest"

	"github.com/DIMO-Network/node-services/relay/internal/metrics"
)

// shortRetryAfter makes a minute's Retry-After pass quickly.
func shortRetryAfter(t *testing.T) {
	oldMin, oldMax := minRetryAfter, maxRetryAfter
	minRetryAfter, maxRetryAfter = 20*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { minRetryAfter, maxRetryAfter = oldMin, oldMax })
}

func committedOffsets(b *bed, node string) []int64 {
	b.t.Helper()
	offs, err := kadm.NewClient(b.prod).FetchOffsets(b.t.Context(), "node-relay."+node)
	if err != nil {
		return nil
	}
	var out []int64
	offs.Each(func(o kadm.OffsetResponse) {
		if o.At > 0 {
			out = append(out, o.At)
		}
	})
	return out
}

// deleteBefore drops the records before offset in key's partition.
func deleteBefore(b *bed, key string, offset int64) {
	b.t.Helper()
	adm := kadm.NewClient(b.prod)
	ends, err := adm.ListEndOffsets(b.t.Context(), signalsTopic)
	require.NoError(b.t, err)
	ends.Each(func(o kadm.ListedOffset) {
		if o.Offset == 0 {
			return
		}
		var to kadm.Offsets
		to.AddOffset(o.Topic, o.Partition, offset, -1)
		_, err := adm.DeleteRecords(b.t.Context(), to)
		require.NoError(b.t, err)
	})
}

// A record produced while the group finds out where to start is not skipped,
// before whichever of those requests Kafka gets it.
func TestWorker_StartSkipsNothing(t *testing.T) {
	for i := range 10 {
		b, n := newBed(t), newFakeNode(t)
		b.routes.set("a", 1, b.start)
		var asked atomic.Int32
		b.kafka.ControlKey(int16(kmsg.ListOffsets), func(kmsg.Request) (kmsg.Response, error, bool) {
			b.kafka.KeepControl()
			if int(asked.Add(1)) == i+1 {
				b.kafka.SleepControl(func() { b.produce(1, 1, time.Now()) })
			}
			return nil, nil, false
		})
		stop := b.run(b.worker("a", n.URL))
		quiet := func() bool { // no request for a while: it knows where to start
			before := asked.Load()
			time.Sleep(200 * time.Millisecond)
			return before > 0 && asked.Load() == before
		}
		require.Eventually(t, quiet, 10*time.Second, time.Millisecond)
		fired := int(asked.Load()) > i
		b.produce(1, 2, time.Now())
		want := []string{car(1) + "/2"}
		if fired {
			want = []string{car(1) + "/1", car(1) + "/2"}
		}
		eventually(t, want, n)
		stop()
		if !fired {
			require.Greater(t, i, 1, "the group asks at least twice")
			return
		}
	}
	t.Fatal("the group never stopped asking")
}

// The group's start is told to Kafka before anything is delivered, so a relay
// that restarts sees what retention took while the node was down.
func TestWorker_CountsWhatANewNodeLost(t *testing.T) {
	for name, tt := range map[string]struct {
		ran  bool // before retention passed
		want float64
	}{"ran before": {true, 3}, "never ran": {false, 1}} {
		t.Run(name, func(t *testing.T) {
			b, n := newBed(t), newFakeNode(t)
			metrics.Lost.DeleteLabelValues("newlossy")
			b.routes.set("newlossy", 1, b.start)
			n.set(refuse(http.StatusServiceUnavailable, ""))
			if tt.ran {
				w := b.worker("newlossy", n.URL)
				w.Backoff = Backoff
				stop := b.run(w)
				require.Eventually(t, func() bool { return groupKnown(b, "newlossy") == 4 }, 5*time.Second, 5*time.Millisecond)
				stop()
			}
			for i := range 5 {
				b.produce(1, float64(i), time.Now())
			}
			deleteBefore(b, did(testContract, 1), 3)
			n.set(nil)
			b.run(b.worker("newlossy", n.URL))
			eventually(t, []string{car(1) + "/3", car(1) + "/4"}, n)
			assert.Equal(t, tt.want, testutil.ToFloat64(metrics.Lost.WithLabelValues("newlossy")))
		})
	}
}

// groupKnown is how many partitions node's group has a commit for.
func groupKnown(b *bed, node string) int {
	n := 0
	offs, err := kadm.NewClient(b.prod).FetchOffsets(b.t.Context(), "node-relay."+node)
	require.NoError(b.t, err)
	offs.Each(func(kadm.OffsetResponse) { n++ })
	return n
}

// A new node whose first vehicle has just been connected lost nothing, however
// much retention took before.
func TestWorker_NewConnectionIsNoLoss(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	metrics.Lost.DeleteLabelValues("fresh")
	for i := range 5 {
		b.produce(1, float64(i), time.Now())
	}
	deleteBefore(b, did(testContract, 1), 5)
	time.Sleep(2 * time.Millisecond)
	b.routes.set("fresh", 1, time.Now())
	time.Sleep(2 * time.Millisecond)
	b.produce(1, 6, time.Now())
	b.run(b.worker("fresh", n.URL))
	eventually(t, []string{car(1) + "/6"}, n)
	assert.Zero(t, testutil.ToFloat64(metrics.Lost.WithLabelValues("fresh")))
}

// Another pod took car 1's partition over while the node was down: this one no
// longer sends its events, and goes on with the rest.
func TestWorker_PartitionTakenOver(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1, 2)
	parts := map[uint64]int32{}
	for c := uint64(1); c <= 2; c++ {
		r := b.reading(c, 1, time.Now())
		b.many(r)
		parts[c] = r.Partition
	}
	require.NotEqual(t, parts[1], parts[2], "the cars' keys must be in different partitions")
	n.set(refuse(http.StatusServiceUnavailable, ""))
	w := b.worker("a", n.URL)
	b.run(w)
	n.during(t, func() { w.lost(map[string][]int32{signalsTopic: {parts[1]}}) })
	n.set(nil)
	eventually(t, []string{car(2) + "/1"}, n)
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, []string{car(2) + "/1"}, n.taken())
	assert.EqualValues(t, 1, committed(b, "a"), "nor commits it")
}

// The relay can't tell any more what is routed, in the middle of an outage: it
// stops asking the node, and goes on when it can.
func TestWorker_PausedWhileRetrying(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1)
	n.set(refuse(http.StatusServiceUnavailable, ""))
	b.many(b.reading(1, 1, time.Now()))
	b.run(b.worker("a", n.URL))
	n.during(t, func() { b.routes.pause(true) })
	posts := n.requests()
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, posts, n.requests())
	n.set(nil)
	b.routes.pause(false)
	eventually(t, []string{car(1) + "/1"}, n)
}

func TestWorker_Limits(t *testing.T) {
	const cars, each = 6, 4
	for name, tt := range map[string]struct {
		limits   Limits
		requests int
		most     func(events []fakeEvent) bool
	}{
		"events":   {Limits{MaxEvents: 5, MaxVehicles: 100, MaxBytes: 1 << 20}, 5, func(e []fakeEvent) bool { return len(e) <= 5 }},
		"vehicles": {Limits{MaxEvents: 500, MaxVehicles: 2, MaxBytes: 1 << 20}, 3, func(e []fakeEvent) bool { return len(vehiclesOf(e)) <= 2 }},
		"bytes":    {Limits{MaxEvents: 500, MaxVehicles: 100, MaxBytes: 2500}, 5, nil},
	} {
		t.Run(name, func(t *testing.T) {
			b, n := newBedOf(t, 1), newFakeNode(t)
			var recs []*kgo.Record
			var want []string
			for c := uint64(1); c <= cars; c++ { // car by car
				b.route("a", c)
				for i := range each {
					recs = append(recs, b.reading(c, float64(i), time.Now()))
					want = append(want, fmt.Sprintf("%s/%d", car(c), i))
				}
			}
			b.many(recs...)
			ok := true
			n.batch = func(events []fakeEvent, size int) {
				ok = ok && (tt.most == nil || tt.most(events)) && size <= tt.limits.MaxBytes+len(events)+1
			}
			w := b.worker("a", n.URL)
			w.Limits = tt.limits
			b.run(w)
			eventually(t, want, n)
			assert.True(t, ok, "a request over the limit")
			assert.GreaterOrEqual(t, n.requests(), tt.requests)
		})
	}
}

func vehiclesOf(events []fakeEvent) map[string]bool {
	out := map[string]bool{}
	for _, e := range events {
		out[e.Subject] = true
	}
	return out
}

// A record that can never be signed is dropped, and doesn't stop the node.
func TestWorker_UnsignableRecord(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	b.route("a", 1)
	bad := b.reading(1, 1, time.Now())
	bad.Value = bytes.Replace(bad.Value, []byte(`"producer":"`), []byte(`"producer":"a\nb`), 1)
	b.many(bad, b.reading(1, 2, time.Now()))
	b.run(b.worker("a", n.URL))
	eventually(t, []string{car(1) + "/2"}, n)
	b.finished("a")
}

// Pods come and go while data flows, and one car can't be checked for part of
// it: every event arrives.
func TestWorker_Rebalance(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1, 2, 3)
	n.judges(judgeCars(ingest.CodeUnavailable, 3))
	b.run(b.worker("a", n.URL))
	var want []string
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-quit:
				return
			case <-time.After(5 * time.Millisecond):
			}
			c := uint64(1 + i%3)
			b.produce(c, float64(i), time.Now())
			want = append(want, fmt.Sprintf("%s/%d", car(c), i))
		}
	}()
	for i := range 3 {
		stop := b.run(b.worker("a", n.URL))
		time.Sleep(400 * time.Millisecond)
		if i == 1 {
			n.judges(nil)
		}
		stop()
		time.Sleep(200 * time.Millisecond)
	}
	close(quit)
	<-done
	within(t, 20*time.Second, want, n)
	b.finished("a")
	got := n.taken()
	t.Logf("%d events, sent %d times", len(want), len(got))
	assert.Less(t, len(got), 2*len(want))
}
