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
	"github.com/stretchr/testify/require"
)

// Many vehicles whose questions the org host does not answer, more than the
// consumer may have pending and far more than it has slots, do not hold up a
// vehicle whose questions it does answer. Every message that fails is waiting
// to be delivered again or in the dead-letter stream.
//
// Not parallel: it needs vtnats.BackpressureNakDelay at its default.
func TestManyFailingVehiclesDoNotStallTheRest(t *testing.T) {
	const failing, healthy, maxAckPending, slots = 3000, 100, 1000, 50
	for name, refuse := range map[string]http.HandlerFunc{
		"429": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		},
		"timeout": func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
	} {
		t.Run(name, func(t *testing.T) {
			host := newOrgHost(t, func(w http.ResponseWriter, r *http.Request) {
				var req authorizeRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				if strings.HasPrefix(req.Vehicle, "did:dimo:bad") {
					refuse(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(delegation.Coverage{Historical: map[string]delegation.Set{"telemetry:read": delegation.All()}})
			})
			checker := NewChecker(host, Config{})

			srv, err := natsserver.NewServer(&natsserver.Options{Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoLog: true, NoSigs: true})
			require.NoError(t, err)
			srv.Start()
			t.Cleanup(func() { srv.Shutdown(); srv.WaitForShutdown() })
			require.True(t, srv.ReadyForConnections(10*time.Second))
			client, err := vtnats.Connect(t.Context(), config.NATSSettings{
				URL: srv.ClientURL(), SignalsStream: "SIG", DLQStream: "DLQ", DLQSubject: "dlq.>", MaxDeliver: 5, MaxAckPending: maxAckPending, FetchBatch: 100,
			}, zerolog.Nop())
			require.NoError(t, err)
			t.Cleanup(func() { _ = client.Close() })
			_, err = client.JS.CreateStream(t.Context(), jetstream.StreamConfig{Name: "SIG", Subjects: []string{"sig.>"}})
			require.NoError(t, err)
			dlq, err := client.JS.CreateStream(t.Context(), jetstream.StreamConfig{Name: "DLQ", Subjects: []string{"dlq.>"}})
			require.NoError(t, err)
			cons, err := client.EnsureConsumer(t.Context(), vtnats.ConsumerSpec{
				Stream: "SIG", Durable: "c", FilterSubjects: []string{"sig.>"}, DeliverPolicy: jetstream.DeliverAllPolicy,
				MaxDeliver: 5, AckWait: 45 * time.Second, MaxAckPending: maxAckPending,
			})
			require.NoError(t, err)

			publish := func(kind string, n int) {
				for i := range n {
					_, err := client.JS.PublishAsync("sig.speed", fmt.Appendf(nil, `{"subject":"did:dimo:%s%d"}`, kind, i))
					require.NoError(t, err)
				}
				<-client.JS.PublishAsyncComplete()
			}
			publish("bad", failing)
			publish("good", healthy) // behind all of them

			var delivered atomic.Int32
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			go func() {
				_ = client.PullLoop(ctx, cons, slots, func(ctx context.Context, payload []byte) error {
					var msg struct {
						Subject string `json:"subject"`
					}
					_ = json.Unmarshal(payload, &msg)
					if _, err := checker.Check(ctx, owner, msg.Subject, []string{"telemetry:read"}, time.Now()); err != nil {
						return err
					}
					delivered.Add(1)
					return nil
				})
			}()
			started := time.Now()
			require.Eventually(t, func() bool { return delivered.Load() == healthy }, 25*time.Second, 20*time.Millisecond, "the healthy vehicles' messages are held up")
			t.Logf("healthy vehicles served after %s", time.Since(started).Round(time.Millisecond))

			require.Eventually(t, func() bool {
				dead, err := dlq.Info(t.Context())
				if err != nil {
					return false
				}
				waiting, err := cons.Info(t.Context())
				return err == nil && waiting.NumPending == 0 && dead.State.Msgs+uint64(waiting.NumAckPending) == failing
			}, 10*time.Second, 50*time.Millisecond, "no message is lost")
		})
	}
}
