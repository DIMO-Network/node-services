package deliver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/DIMO-Network/node-services/internal/ingest"
)

// asked counts the commits Kafka is asked for.
func (b *bed) asked() *atomic.Int32 {
	var n atomic.Int32
	b.kafka.ControlKey(kmsg.OffsetCommit.Int16(), func(kmsg.Request) (kmsg.Response, error, bool) {
		b.kafka.KeepControl()
		n.Add(1)
		return nil, nil, false
	})
	return &n
}

// patient is a worker that commits only when it must.
func (b *bed) patient(node, url string) *Worker {
	w := b.worker(node, url)
	w.commitEvery = time.Hour
	return w
}

// joined waits until the group's beginning is committed, which is done at once.
func (b *bed) joined(node string, partitions int) {
	b.t.Helper()
	require.Eventually(b.t, func() bool { return groupKnown(b, node) == partitions }, 10*time.Second, 5*time.Millisecond)
}

// passes waits until w has dealt with every record there is.
func (b *bed) passes(w *Worker, records int64) {
	b.t.Helper()
	require.Eventually(b.t, func() bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		var n int64
		for _, p := range w.parts {
			n += max(0, p.due)
		}
		return n == records
	}, 10*time.Second, 5*time.Millisecond)
}

// Most records are other nodes'.
func TestWorker_CommitsSeldom(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1)
	asked := b.asked()
	b.runOn(b.worker("a", n.URL), signalsTopic)
	b.joined("a", 2)
	time.Sleep(1500 * time.Millisecond)
	asked.Store(0)
	for i := range 200 {
		b.produce(2, float64(i), time.Now())
		time.Sleep(10 * time.Millisecond)
	}
	assert.LessOrEqual(t, asked.Load(), int32(4), "in 2 seconds or a little more")
	b.finished("a") // though no record comes any more
	asked.Store(0)
	time.Sleep(1500 * time.Millisecond)
	assert.Zero(t, asked.Load(), "with nothing to tell")
}

func TestWorker_CommitsWhatItSentAtOnce(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1)
	b.run(b.patient("a", n.URL))
	for i := range 3 {
		b.produce(2, float64(i), time.Now())
		b.produce(1, float64(i), time.Now())
		require.Eventually(t, func() bool { return len(n.taken()) == i+1 }, 10*time.Second, 5*time.Millisecond)
		b.finished("a")
	}
}

// An orderly stop, and another pod that takes a partition over: Kafka knows how far
// this one was, so nobody goes over a record twice.
func TestWorker_CommitsWhenItLeaves(t *testing.T) {
	for _, how := range []string{"stop", "rebalance"} {
		t.Run(how, func(t *testing.T) {
			b, n := newBed(t), newFakeNode(t)
			b.route("a", 1)
			w := b.patient("a", n.URL)
			stop := b.runOn(w, signalsTopic)
			b.joined("a", 2)
			var recs []*kgo.Record
			for c := range uint64(20) {
				recs = append(recs, b.reading(100+c, 1, time.Now()))
			}
			b.many(recs...)
			b.passes(w, 20)
			require.Zero(t, committed(b, "a"))
			if how == "stop" {
				stop()
				assert.EqualValues(t, 20, committed(b, "a"))
				return
			}
			second := b.patient("a", n.URL)
			b.runOn(second, signalsTopic)
			// Kafka gives it a partition where the commit is, and nothing is after that.
			require.Eventually(t, func() bool {
				second.mu.Lock()
				defer second.mu.Unlock()
				for _, p := range second.parts {
					return p.done >= 0
				}
				return false
			}, 20*time.Second, 5*time.Millisecond)
			time.Sleep(200 * time.Millisecond)
			second.mu.Lock()
			defer second.mu.Unlock()
			require.Len(t, second.parts, 1)
			for id, p := range second.parts {
				assert.Positive(t, p.done, "%v", id)
				assert.EqualValues(t, -1, p.next, "it read records again")
			}
		})
	}
}

// What waits, and what comes after it, is not told to Kafka, however the pod goes.
func TestWorker_NeverCommitsPastWhatWaits(t *testing.T) {
	b, n := newBedOf(t, 1), newFakeNode(t)
	b.route("a", 1, 3)
	n.judges(judgeCars(ingest.CodeUnavailable, 3))
	w := b.worker("a", n.URL)
	stop := b.run(w)
	b.many(b.reading(2, 1, time.Now()), b.reading(1, 1, time.Now()), b.reading(3, 1, time.Now()), b.reading(1, 2, time.Now()), b.reading(2, 2, time.Now()))
	require.Eventually(t, func() bool { return len(n.taken()) == 2 }, 10*time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool { return committed(b, "a") == 2 }, 10*time.Second, 5*time.Millisecond)
	time.Sleep(1500 * time.Millisecond)
	assert.EqualValues(t, 3, w.LagRecords(), "from the waiting one on")

	// A pause: nothing goes on, neither here nor at Kafka.
	b.routes.pause(true)
	b.many(b.reading(1, 3, time.Now()), b.reading(2, 3, time.Now()))
	time.Sleep(1500 * time.Millisecond)
	assert.EqualValues(t, 2, committed(b, "a"))
	stop()
	assert.EqualValues(t, 2, committed(b, "a"), "nor at the stop")

	b.routes.pause(false)
	n.judges(nil)
	b.run(b.worker("a", n.URL))
	arrived(t, []string{car(1) + "/1", car(1) + "/2", car(1) + "/3", car(3) + "/1"}, n)
	b.finished("a")
}

// A record that is passed over counts as finished at once, not only when Kafka knows.
func TestWorker_LagWithoutACommit(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1)
	w := b.patient("a", n.URL)
	b.runOn(w, signalsTopic)
	b.joined("a", 2)
	for i := range 20 {
		b.produce(uint64(10+i), 1, time.Now())
	}
	b.passes(w, 20)
	assert.Zero(t, committed(b, "a"))
	assert.Zero(t, w.LagRecords())
}

// wire is a pod's network, which goes with it.
type wire struct {
	mu    sync.Mutex
	conns []net.Conn
	cut   bool
}

func (l *wire) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cut {
		return nil, errors.New("killed")
	}
	c, err := new(net.Dialer).DialContext(ctx, network, addr)
	if err == nil {
		l.conns = append(l.conns, c)
	}
	return c, err
}

func (l *wire) kill() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cut = true
	for _, c := range l.conns {
		_ = c.Close()
	}
}

// runToKill runs w as a pod that is killed: from then on it reaches Kafka no more. kill
// waits for the end of w, after freeing what holds it.
func (b *bed) runToKill(w *Worker) (kill func(free func())) {
	b.t.Helper()
	l := &wire{}
	since, _ := b.routes.Earliest(w.NodeID)
	c, err := kgo.NewClient(append(w.KafkaOpts(since, signalsTopic), kgo.SeedBrokers(b.kafka.ListenAddrs()...),
		kgo.FetchMaxWait(20*time.Millisecond), kgo.Dialer(l.dial), kgo.SessionTimeout(time.Second), kgo.HeartbeatInterval(100*time.Millisecond))...)
	require.NoError(b.t, err)
	w.Kafka = c
	ctx, cancel := context.WithCancel(b.t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = w.Run(ctx) }()
	return func(free func()) {
		l.kill()
		cancel()
		free()
		<-done
		go c.Close() // it tries to say goodbye for a while
	}
}

// A pod that is killed tells Kafka nothing. The next one may send some events again,
// with the IDs they had, so the node keeps one of each; and it misses none.
func TestWorker_Killed(t *testing.T) {
	b, n := newBed(t), newFakeNode(t)
	b.route("a", 1, 2, 3)
	var want []string
	produce := func(count int) {
		for range count {
			v := len(want)
			c := uint64(1 + v%3)
			b.many(b.reading(c, float64(v), time.Now()), b.reading(50+c, 0, time.Now()))
			want = append(want, fmt.Sprintf("%s/%d", car(c), v))
		}
	}
	for range 6 {
		kill := b.runToKill(b.worker("a", n.URL))
		had := len(n.taken())
		produce(40)
		require.Eventually(t, func() bool { return len(n.taken()) > had+10 }, 15*time.Second, time.Millisecond)
		kill(func() {})
	}
	produce(5)
	b.run(b.worker("a", n.URL))
	within(t, 30*time.Second, want, n)
	b.finished("a")
	n.mu.Lock()
	defer n.mu.Unlock()
	ids := map[string]string{}
	for i, e := range n.got {
		if id, ok := ids[e]; ok {
			assert.Equal(t, id, n.ids[i], e)
		}
		ids[e] = n.ids[i]
	}
	t.Logf("%d events, %d sent again", len(want), len(n.got)-len(want))
}
