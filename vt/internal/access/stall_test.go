package access

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/vt/internal/config"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

// pipeline is the Checker behind a pull loop on a NATS server in this process,
// with an org host that answers with answer.
type pipeline struct {
	client  *vtnats.Client
	cons    jetstream.Consumer
	dlq     jetstream.Stream
	checker *Checker
	// good and others count the messages served, of vehicles named good and of
	// the rest, runs every time a message was handled, and failed every time one
	// was sent back.
	good, others, runs, failed atomic.Int32
}

func grantAll(w http.ResponseWriter) {
	_ = json.NewEncoder(w).Encode(delegation.Coverage{Historical: map[string]delegation.Set{"telemetry:read": delegation.All()}})
}

// newPipeline allows maxAckPending pending messages. The ladder nil is the
// default one; a flat one makes each redelivery come after the delay asked for.
func newPipeline(t *testing.T, maxAckPending int, ladder []time.Duration, answer func(w http.ResponseWriter, r *http.Request, vehicle string)) *pipeline {
	t.Helper()
	p := &pipeline{checker: NewChecker(newOrgHost(t, func(w http.ResponseWriter, r *http.Request) {
		var req authorizeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		answer(w, r, req.Vehicle)
	}), Config{})}
	srv, err := natsserver.NewServer(&natsserver.Options{Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true})
	require.NoError(t, err)
	srv.Start()
	t.Cleanup(func() { srv.Shutdown(); srv.WaitForShutdown() })
	require.True(t, srv.ReadyForConnections(10*time.Second))
	p.client, err = vtnats.Connect(t.Context(), config.NATSSettings{
		URL: srv.ClientURL(), SignalsStream: "SIG", DLQStream: "DLQ", DLQSubject: "dlq.>", MaxDeliver: 5, MaxAckPending: maxAckPending, FetchBatch: 100,
	}, zerolog.Nop())
	require.NoError(t, err)
	t.Cleanup(func() { _ = p.client.Close() })
	_, err = p.client.JS.CreateStream(t.Context(), jetstream.StreamConfig{Name: "SIG", Subjects: []string{"sig.>"}})
	require.NoError(t, err)
	p.dlq, err = p.client.JS.CreateStream(t.Context(), jetstream.StreamConfig{Name: "DLQ", Subjects: []string{"dlq.>"}})
	require.NoError(t, err)
	p.cons, err = p.client.EnsureConsumer(t.Context(), vtnats.ConsumerSpec{
		Stream: "SIG", Durable: "c", FilterSubjects: []string{"sig.>"}, DeliverPolicy: jetstream.DeliverAllPolicy,
		MaxDeliver: 5, AckWait: 45 * time.Second, MaxAckPending: maxAckPending, BackOff: ladder,
	})
	require.NoError(t, err)
	return p
}

func (p *pipeline) publish(t *testing.T, kind string, vehicles, each int) {
	t.Helper()
	for range each {
		for i := range vehicles {
			_, err := p.client.JS.PublishAsync("sig.speed", fmt.Appendf(nil, `{"subject":"did:dimo:%s%d"}`, kind, i))
			require.NoError(t, err)
			if i%1000 == 999 {
				<-p.client.JS.PublishAsyncComplete()
			}
		}
	}
	<-p.client.JS.PublishAsyncComplete()
}

// warm has the grants of the vehicles named kind remembered already.
func (p *pipeline) warm(kind string, vehicles int) {
	for i := range vehicles {
		p.checker.cache.Set(cacheKey(owner, fmt.Sprintf("did:dimo:%s%d", kind, i), []string{"telemetry:read"}),
			&delegation.Coverage{Historical: map[string]delegation.Set{"telemetry:read": delegation.All()}}, time.Hour)
	}
}

func (p *pipeline) run(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = p.client.PullLoop(ctx, p.cons, 50, func(ctx context.Context, payload []byte) error {
			p.runs.Add(1)
			var msg struct {
				Subject string `json:"subject"`
			}
			_ = json.Unmarshal(payload, &msg)
			if _, err := p.checker.Check(ctx, owner, msg.Subject, []string{"telemetry:read"}, time.Now()); err != nil {
				p.failed.Add(1)
				return err
			}
			if strings.HasPrefix(msg.Subject, "did:dimo:good") {
				p.good.Add(1)
			} else {
				p.others.Add(1)
			}
			return nil
		})
	}()
	t.Cleanup(func() { cancel(); <-done })
}

func (p *pipeline) dead(t *testing.T) int {
	t.Helper()
	info, err := p.dlq.Info(t.Context())
	require.NoError(t, err)
	return int(info.State.Msgs)
}

// Many vehicles whose questions the org host does not answer, more than the
// consumer may have pending and far more than it has slots, do not hold up a
// vehicle whose grant is known, nor, when the host fails fast, one it does
// answer for. Every message that fails is waiting to be delivered again or in
// the dead-letter stream.
func TestManyFailingVehiclesDoNotStallTheRest(t *testing.T) {
	const failing, healthy = 3000, 100
	for name, tc := range map[string]struct {
		refuse http.HandlerFunc
		known  bool
	}{
		"503":     {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, false},
		"timeout": {func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }, true},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPipeline(t, 1000, nil, func(w http.ResponseWriter, r *http.Request, vehicle string) {
				if strings.HasPrefix(vehicle, "did:dimo:bad") {
					tc.refuse(w, r)
					return
				}
				grantAll(w)
			})
			if tc.known {
				p.warm("good", healthy)
			}
			p.publish(t, "bad", failing, 1)
			p.publish(t, "good", healthy, 1) // behind all of them
			started := time.Now()
			p.run(t)
			require.Eventually(t, func() bool { return p.good.Load() == healthy }, askTimeout+5*time.Second, 20*time.Millisecond, "the healthy vehicles' messages are held up")
			t.Logf("healthy vehicles served after %s", time.Since(started).Round(time.Millisecond))
			require.Eventually(t, func() bool {
				waiting, err := p.cons.Info(t.Context())
				return err == nil && waiting.NumPending == 0 && p.dead(t)+waiting.NumAckPending == failing
			}, 10*time.Second, 50*time.Millisecond, "no message is lost")
		})
	}
}

// limitedHost answers perSecond questions a second, after a burst of 40, and the
// rest with 429.
func limitedHost(perSecond rate.Limit) func(http.ResponseWriter, *http.Request, string) {
	limit := rate.NewLimiter(perSecond, 40)
	return func(w http.ResponseWriter, _ *http.Request, _ string) {
		if !limit.Allow() {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		grantAll(w)
	}
}

// A cold start on a node with more vehicles than its rate at the org host: every
// grant is asked for at once. No message is dead-lettered, whether they can all
// wait or not, and while they can, vehicles whose grant is known are served at
// once.
func TestColdStartAtALimitedOrgHost(t *testing.T) {
	old := vtnats.BackpressureNakDelay
	vtnats.BackpressureNakDelay = 10 * time.Second
	t.Cleanup(func() { vtnats.BackpressureNakDelay = old })
	for name, maxAckPending := range map[string]int{"room for all": 10_000, "room for few": 1200} {
		t.Run(name, func(t *testing.T) {
			const cars, each, healthy = 500, 4, 100
			p := newPipeline(t, maxAckPending, []time.Duration{45 * time.Second}, limitedHost(50))
			p.warm("good", healthy)
			p.publish(t, "car", cars, each)
			p.publish(t, "good", healthy, 1)
			started := time.Now()
			p.run(t)
			if maxAckPending > 2*cars*each {
				require.Eventually(t, func() bool { return p.good.Load() == healthy }, 5*time.Second, 10*time.Millisecond)
				t.Logf("vehicles with a known grant served after %s", time.Since(started).Round(time.Millisecond))
			}
			require.Eventually(t, func() bool { return p.others.Load() == cars*each && p.good.Load() == healthy }, 90*time.Second, 50*time.Millisecond)
			t.Logf("all served after %s", time.Since(started).Round(time.Millisecond))
			assert.Zero(t, p.dead(t))
		})
	}
}

// An org host that takes 200 ms is slow, not hanging, even when it never answers
// for one vehicle: a backlog waits for it and every other message is served on
// its first delivery.
func TestBacklogAtASlowOrgHost(t *testing.T) {
	const cars = 1500
	p := newPipeline(t, 5000, nil, func(w http.ResponseWriter, r *http.Request, vehicle string) {
		if vehicle == "did:dimo:hung0" {
			<-r.Context().Done()
			return
		}
		time.Sleep(200 * time.Millisecond)
		grantAll(w)
	})
	p.publish(t, "hung", 1, 1)
	p.publish(t, "car", cars, 1)
	p.run(t)
	require.Eventually(t, func() bool { return p.others.Load() == cars }, 25*time.Second, 20*time.Millisecond)
	require.Eventually(t, func() bool { return p.runs.Load() == cars+1 }, askTimeout, 20*time.Millisecond)
	assert.Zero(t, p.dead(t))
}

// One 429 in steady traffic delays the messages that ask while it lasts, and
// none after.
func TestSteadyTrafficAfterOne429(t *testing.T) {
	var limit atomic.Bool
	p := newPipeline(t, 5000, nil, func(w http.ResponseWriter, _ *http.Request, _ string) {
		if limit.CompareAndSwap(true, false) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		time.Sleep(30 * time.Millisecond)
		grantAll(w)
	})
	p.run(t)
	// 200 messages a second, each a new question.
	n := 0
	send := func(seconds int) {
		for range 10 * seconds {
			p.publish(t, fmt.Sprintf("batch%d-", n), 20, 1)
			n += 20
			time.Sleep(100 * time.Millisecond)
		}
	}
	send(2)
	limit.Store(true)
	send(3)
	late := p.failed.Load()
	assert.Positive(t, late)
	assert.LessOrEqual(t, late, int32(300), "a second of them")
	send(5)
	require.Eventually(t, func() bool { return p.runs.Load() >= int32(n) }, 2*time.Second, 10*time.Millisecond)
	assert.Equal(t, late, p.failed.Load(), "back to normal")
}
