package deliver

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// shortRetryAfter makes a minute's Retry-After pass quickly.
func shortRetryAfter(t *testing.T) {
	old := maxRetryAfter
	maxRetryAfter = 20 * time.Millisecond
	t.Cleanup(func() { maxRetryAfter = old })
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
			time.Sleep(100 * time.Millisecond)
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
