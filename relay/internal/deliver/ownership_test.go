package deliver

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/DIMO-Network/node-services/internal/ingest"
)

// Three pods that come and go fast, members thrown out at random as after a hang,
// commits that arrive late, pods stopped in the middle: every event arrives.
//
// RELAY_TEST_ROUNDS=48 is about 340,000 events. CI's one round is no more than a
// check that nothing is grossly wrong: TestWorker_PartitionGoneAndBack is what
// guards the fault that this was written for.
func TestWorker_ChangesOfOwnership(t *testing.T) {
	rounds, base := 1, uint64(1)
	if n, err := strconv.Atoi(os.Getenv("RELAY_TEST_ROUNDS")); err == nil {
		rounds, base = n, uint64(time.Now().UnixNano())
	}
	var total, thrown, late, joins, moved atomic.Int64
	t.Run("all", func(t *testing.T) {
		for round := range uint64(rounds) {
			t.Run(fmt.Sprint(round), func(t *testing.T) {
				t.Parallel()
				r := rand.New(rand.NewPCG(base+round, 7))
				b, n := newBedOf(t, 6), newFakeNode(t)
				node := fmt.Sprint("owners-", round)
				var cars []uint64
				for c := range uint64(40) {
					cars = append(cars, c+1)
				}
				b.route(node, cars...)
				var calm atomic.Bool
				until := map[string]time.Time{} // the node judges one request at a time
				n.judges(func(e fakeEvent) ingest.Code {
					if calm.Load() {
						return ""
					}
					u, ok := until[e.Subject]
					if !ok || time.Since(u) > 300*time.Millisecond {
						u = time.Now().Add(-time.Millisecond)
						if rand.IntN(100) < 60 {
							u = time.Now().Add(time.Duration(rand.IntN(1500)) * time.Millisecond)
						}
						until[e.Subject] = u
					}
					if time.Now().Before(u) {
						return ingest.CodeUnavailable
					}
					return ""
				})
				b.kafka.ControlKey(int16(kmsg.Heartbeat), func(req kmsg.Request) (kmsg.Response, error, bool) {
					b.kafka.KeepControl()
					if !calm.Load() && rand.IntN(8) == 0 {
						thrown.Add(1)
						resp := req.ResponseKind().(*kmsg.HeartbeatResponse)
						resp.ErrorCode = []int16{kerr.UnknownMemberID.Code, kerr.IllegalGeneration.Code, kerr.RebalanceInProgress.Code}[rand.IntN(3)]
						return resp, nil, true
					}
					return nil, nil, false
				})
				b.kafka.ControlKey(int16(kmsg.OffsetCommit), func(kmsg.Request) (kmsg.Response, error, bool) {
					b.kafka.KeepControl()
					if !calm.Load() && rand.IntN(3) == 0 {
						late.Add(1)
						d := time.Duration(rand.IntN(150)) * time.Millisecond
						b.kafka.SleepControl(func() { time.Sleep(d) })
					}
					return nil, nil, false
				})
				pod := func() func() {
					joins.Add(1)
					ctx, cancel := context.WithCancel(context.Background())
					done := make(chan struct{})
					go func() {
						defer close(done)
						for ctx.Err() == nil { // as the manager does
							w := b.worker(node, n.URL)
							w.wait.most = 20
							since, _ := b.routes.Earliest(node)
							c, err := kgo.NewClient(append(w.KafkaOpts(since, signalsTopic, eventsTopic), kgo.SeedBrokers(b.kafka.ListenAddrs()...), kgo.FetchMaxWait(30*time.Millisecond),
								kgo.HeartbeatInterval(100*time.Millisecond), kgo.SessionTimeout(6*time.Second), kgo.RebalanceTimeout(2*time.Second))...)
							if err != nil {
								t.Error(err)
								return
							}
							w.Kafka = c
							if errors.Is(w.Run(ctx), errMoved) {
								moved.Add(1)
							}
							c.Close()
						}
					}()
					return sync.OnceFunc(func() { cancel(); <-done })
				}
				pods := []func(){pod(), nil, nil}
				var want []string
				for range 200 {
					var recs []*kgo.Record
					for range 1 + r.IntN(70) {
						c := cars[r.IntN(len(cars))]
						recs = append(recs, b.reading(c, float64(len(want)), time.Now()))
						want = append(want, fmt.Sprintf("%s/%d", car(c), len(want)))
					}
					b.many(recs...)
					time.Sleep(time.Duration(r.IntN(60)) * time.Millisecond)
					if r.IntN(12) == 0 {
						i := r.IntN(3)
						if pods[i] == nil {
							pods[i] = pod()
						} else {
							pods[i]()
							pods[i] = nil
						}
					}
				}
				calm.Store(true)
				for i := range pods {
					if pods[i] != nil {
						pods[i]()
					}
				}
				stop := pod()
				defer stop()
				defer func() {
					if t.Failed() {
						t.Logf("seed %d, the group's place is %d", base+round, committed(b, node))
					}
				}()
				within(t, time.Minute, want, n)
				total.Add(int64(len(want)))
			})
		}
	})
	t.Logf("%d events; %d pods started, %d members thrown out, %d late commits, %d restarts by errMoved", total.Load(), joins.Load(), thrown.Load(), late.Load(), moved.Load())
}
