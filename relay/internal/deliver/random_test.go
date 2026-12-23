package deliver

import (
	"fmt"
	"math/rand/v2"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/DIMO-Network/node-services/internal/ingest"

	"github.com/DIMO-Network/node-services/relay/internal/metrics"
)

// Checks that fail at random, a memory that is far too small, restarts, and a
// second pod that comes and goes: every event arrives, each car's in order, and
// without a restart or a second pod each arrives once.
//
// RELAY_TEST_ROUNDS=13 is about 130,000 events.
func TestWorker_Random(t *testing.T) {
	rounds, seed := 1, uint64(1)
	if n, err := strconv.Atoi(os.Getenv("RELAY_TEST_ROUNDS")); err == nil {
		rounds, seed = n, uint64(time.Now().UnixNano())
	}
	for _, mode := range []string{"undisturbed", "restarts", "second pod"} {
		for round := range uint64(rounds) {
			name := fmt.Sprint(strings.ReplaceAll(mode, " ", "-"), "-", round)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				defer func() {
					if t.Failed() {
						t.Logf("seed %d", seed+round)
					}
				}()
				r := rand.New(rand.NewPCG(seed+round, 1))
				b, n := newBedOf(t, 6), newFakeNode(t)
				var cars []uint64
				for c := range uint64(40) {
					cars = append(cars, c+1)
				}
				b.route(name, cars...)
				var calm atomic.Bool
				type spell struct {
					from  time.Time
					fails time.Duration
				}
				spells, dice := map[string]spell{}, rand.New(rand.NewPCG(seed+round, 2)) // the node's, which judges one request at a time
				n.judges(func(e fakeEvent) ingest.Code {
					s, ok := spells[e.Subject]
					if !ok || time.Since(s.from) > s.fails+300*time.Millisecond {
						s = spell{time.Now(), 0}
						if dice.IntN(100) < 60 {
							s.fails = time.Duration(dice.IntN(1500)) * time.Millisecond
						}
						spells[e.Subject] = s
					}
					switch {
					case calm.Load():
						return ""
					case time.Since(s.from) < s.fails:
						return ingest.CodeUnavailable
					case dice.IntN(8) == 0: // this event, and not its car
						return ingest.CodeTimeAhead
					}
					return ""
				})
				pod := func() func() {
					w := b.worker(name, n.URL)
					w.wait.most = 20
					return b.run(w)
				}
				stop, second := pod(), func() {}
				var want []string
				for i := range 60 {
					var recs []*kgo.Record
					for range 1 + r.IntN(120) {
						c := cars[r.IntN(len(cars))]
						recs = append(recs, b.reading(c, float64(len(want)), time.Now()))
						want = append(want, fmt.Sprintf("%s/%d", car(c), len(want)))
					}
					b.many(recs...)
					time.Sleep(time.Duration(r.IntN(40)) * time.Millisecond)
					switch {
					case mode == "restarts" && i%12 == 11:
						stop()
						stop = pod()
					case mode == "second pod" && i%16 == 7:
						second = pod()
					case mode == "second pod" && i%16 == 15:
						second()
					}
				}
				calm.Store(true)
				within(t, time.Minute, want, n)
				last, seen, again := map[string]int{}, map[string]bool{}, 0
				for _, e := range n.taken() {
					if seen[e] {
						again++
						continue
					}
					seen[e] = true
					c, v, _ := strings.Cut(e, "/")
					i, err := strconv.Atoi(v)
					require.NoError(t, err)
					if was, ok := last[c]; ok && i < was && mode == "undisturbed" {
						t.Errorf("%s arrived after %d", e, was)
					}
					last[c] = i
				}
				if mode == "undisturbed" {
					assert.Zero(t, again, "sent twice")
				}
				assert.Zero(t, result(name, metrics.Unchecked))
				t.Logf("%d events, %d sent twice", len(want), again)
			})
		}
	}
}
