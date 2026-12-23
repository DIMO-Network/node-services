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
	// served counts the messages of vehicles named good and of the others, and
	// runs every time a message was handled.
	good, others, runs atomic.Int32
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
// vehicle whose questions it does answer. Every message that fails is waiting
// to be delivered again or in the dead-letter stream.
func TestManyFailingVehiclesDoNotStallTheRest(t *testing.T) {
	const failing, healthy = 3000, 100
	for name, refuse := range map[string]http.HandlerFunc{
		"503":     func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) },
		"timeout": func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
	} {
		t.Run(name, func(t *testing.T) {
			p := newPipeline(t, 1000, nil, func(w http.ResponseWriter, r *http.Request, vehicle string) {
				if strings.HasPrefix(vehicle, "did:dimo:bad") {
					refuse(w, r)
					return
				}
				grantAll(w)
			})
			p.publish(t, "bad", failing, 1)
			p.publish(t, "good", healthy, 1) // behind all of them
			started := time.Now()
			p.run(t)
			require.Eventually(t, func() bool { return p.good.Load() == healthy }, 30*time.Second, 20*time.Millisecond, "the healthy vehicles' messages are held up")
			t.Logf("healthy vehicles served after %s", time.Since(started).Round(time.Millisecond))
			require.Eventually(t, func() bool {
				waiting, err := p.cons.Info(t.Context())
				return err == nil && waiting.NumPending == 0 && p.dead(t)+waiting.NumAckPending == failing
			}, 10*time.Second, 50*time.Millisecond, "no message is lost")
		})
	}
}

// A cold start on a node with more vehicles than its rate at the org host: every
// grant is asked for at once, and the host answers so many a second and the rest
// with 429. No message is dead-lettered, whether they can all wait or not, and
// while they can, vehicles whose grant is known are served at once.
func TestColdStartAtALimitedOrgHost(t *testing.T) {
	old := vtnats.BackpressureNakDelay
	vtnats.BackpressureNakDelay = 3 * time.Second
	t.Cleanup(func() { vtnats.BackpressureNakDelay = old })
	for name, maxAckPending := range map[string]int{"room for all": 10_000, "room for few": 1200} {
		t.Run(name, func(t *testing.T) {
			const cars, each, healthy = 500, 4, 100
			limit := rate.NewLimiter(50, 40)
			var limited atomic.Int32
			p := newPipeline(t, maxAckPending, []time.Duration{45 * time.Second}, func(w http.ResponseWriter, _ *http.Request, _ string) {
				if !limit.Allow() {
					limited.Add(1)
					w.Header().Set("Retry-After", "1")
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				grantAll(w)
			})
			p.warm("good", healthy)
			p.publish(t, "car", cars, each)
			p.publish(t, "good", healthy, 1)
			started := time.Now()
			p.run(t)
			if maxAckPending > 2*cars*each {
				require.Eventually(t, func() bool { return p.good.Load() == healthy }, 10*time.Second, 10*time.Millisecond)
				t.Logf("vehicles with a known grant served after %s", time.Since(started).Round(time.Millisecond))
			}
			require.Eventually(t, func() bool { return p.others.Load() == cars*each && p.good.Load() == healthy }, 60*time.Second, 50*time.Millisecond)
			t.Logf("all served after %s, %d requests limited", time.Since(started).Round(time.Millisecond), limited.Load())
			assert.Zero(t, p.dead(t))
			assert.Less(t, int(limited.Load()), cars, "the pace is kept, not hammered at")
		})
	}
}

// An org host that takes 200 ms is slow, not hanging: a backlog waits for it and
// every message is served on its first delivery.
func TestBacklogAtASlowOrgHost(t *testing.T) {
	const cars = 1500
	p := newPipeline(t, 5000, nil, func(w http.ResponseWriter, _ *http.Request, _ string) {
		time.Sleep(200 * time.Millisecond)
		grantAll(w)
	})
	p.publish(t, "car", cars, 1)
	p.run(t)
	require.Eventually(t, func() bool { return p.others.Load() == cars }, 25*time.Second, 20*time.Millisecond)
	assert.Equal(t, int32(cars), p.runs.Load())
	assert.Zero(t, p.dead(t))
}
