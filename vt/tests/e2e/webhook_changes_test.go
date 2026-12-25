package e2e_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/app"
	"github.com/DIMO-Network/node-services/vt/tests"
	nc "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// TestAChangedWebhookIsUsed changes a webhook that vt is running, and wants
// the running vt to go by the change: what its owner changes with the API, and
// that it was switched off because its endpoint failed.
func TestAChangedWebhookIsUsed(t *testing.T) {
	t.Parallel()
	tc := GetTestServices(t)
	natsServer := setupMockNATSServer(t)
	t.Cleanup(func() { _ = natsServer.Close() })

	did := tests.RandomDID(t)
	settings := tc.Settings
	settings.NATS.Mode = "exclusive"
	settings.NATS.URL = natsServer.URL()
	settings.NATS.SignalsStream, settings.NATS.EventsStream = "CH_SIGNALS", "CH_EVENTS"
	settings.NATS.AuditStream, settings.NATS.DLQStream, settings.NATS.ConfigAuditStream = "CH_AUDIT", "CH_DLQ", "CH_CFG"
	settings.NATS.SignalsSubject, settings.NATS.EventsSubject = "dimo.signals.>", "dimo.events.>"
	settings.NATS.AuditSubject, settings.NATS.DLQSubject = "dimo.trigger.fired.>", "dimo.dlq.>"
	settings.NATS.ConfigAuditSubject = "dimo.config.changed.>"
	settings.NATS.SignalsDurable, settings.NATS.EventsDurable = "ch-sig", "ch-evt"
	settings.NATS.TriggerStateBucket, settings.NATS.SignalHistoryBucket = "ch_state", "ch_hist"
	settings.NATS.Name, settings.NATS.StreamReplicas = "vt-ch", 1
	settings.NATS.SignalsMaxAge, settings.NATS.EventsMaxAge = time.Minute, time.Minute
	settings.NATS.AuditMaxAge, settings.NATS.DLQMaxAge = time.Minute, time.Minute
	settings.NATS.TriggerStateTTL = time.Minute
	settings.NATS.AckWait, settings.NATS.MaxDeliver = 5*time.Second, 10
	settings.NATS.MaxAckPending, settings.NATS.FetchBatch = 1000, 50
	settings.MaxWebhookFailureCount = 3
	settings.Dispatcher.Workers, settings.Dispatcher.QueueSize = 4, 64 // as on a node: sends don't wait for each other
	settings.Dispatcher.BreakerCooldown = 50 * time.Millisecond

	servers, err := app.CreateServers(t.Context(), &settings, zerolog.New(os.Stdout).Level(zerolog.WarnLevel))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	go func() {
		if err := servers.NATSClient.PullLoop(ctx, servers.NATSSignalConsumer, 10, servers.NATSListener.HandleSignalPayload); err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("nats pull loop: %v", err)
		}
	}()
	go func() { _ = servers.Dispatcher.Run(ctx) }()
	go func() { _ = servers.AuditQueue.Run(ctx) }()
	t.Cleanup(func() {
		shutdownCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = servers.NATSClient.Shutdown(shutdownCtx)
	})
	conn, err := nc.Connect(natsServer.URL())
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	js, err := jetstream.New(conn)
	require.NoError(t, err)

	// Endpoints: each records its calls, and fails while down.
	type call struct {
		header http.Header
		body   []byte
	}
	var down atomic.Bool
	var mu sync.Mutex
	calls := map[string][]call{}
	endpoint := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if string(body) == `{"verification": "test"}` {
			_, _ = w.Write([]byte("token"))
			return
		}
		mu.Lock()
		calls[r.URL.Path] = append(calls[r.URL.Path], call{r.Header.Clone(), body})
		mu.Unlock()
		if down.Load() {
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(endpoint.Close)
	got := func(path string) []call {
		mu.Lock()
		defer mu.Unlock()
		return append([]call(nil), calls[path]...)
	}

	owner := tc.Auth.NewDeveloper(t, did, tc.Settings.PublicURL)
	tc.OrgHost.SetAccess(did, true)
	api := func(method, path, body string, out any) {
		t.Helper()
		req, err := newRequest(t.Context(), method, path, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		owner.Authorize(t, req)
		resp, err := servers.Application.Test(req, -1)
		require.NoError(t, err)
		answer, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Less(t, resp.StatusCode, 300, string(answer))
		if out != nil {
			require.NoError(t, json.Unmarshal(answer, out))
		}
	}
	var made struct{ ID, SigningSecret string }
	api("POST", "/v1/webhooks", `{"service":"signals","metricName":"vss.speed","condition":"value > 10","coolDownPeriod":0,"targetURL":"`+endpoint.URL+`/a","verificationToken":"token"}`, &made)
	car := "did:dimo:vehchanges"
	hook := "/v1/webhooks/" + made.ID
	api("POST", hook+"/subscribe/"+car, "", nil)
	status := func() string {
		var all []struct{ Status string }
		api("GET", "/v1/webhooks", "", &all)
		require.Len(t, all, 1)
		return all[0].Status
	}
	// send publishes readings until a new call comes to path.
	send := func(path string, speed float64, why string) call {
		t.Helper()
		before := len(got(path))
		require.Eventually(t, func() bool {
			publishSignal(t, js, car, "speed", speed)
			return len(got(path)) > before
		}, 15*time.Second, 200*time.Millisecond, why)
		all := got(path)
		return all[len(all)-1]
	}

	send("/a", 42, "the webhook never fired")
	require.Equal(t, "enabled", status())

	api("PUT", hook, `{"targetURL":"`+endpoint.URL+`/b","verificationToken":"token"}`, nil)
	send("/b", 42, "a new targetURL is not used")

	api("PUT", hook, `{"condition":"value > 100"}`, nil)
	time.Sleep(time.Second)
	before := len(got("/b"))
	publishSignal(t, js, car, "speed", 42)
	time.Sleep(time.Second)
	require.Len(t, got("/b"), before, "it goes by the old condition")
	send("/b", 142, "a new condition is not used")

	signed := func(c call, secret string) bool {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(c.header.Get("X-DIMO-Timestamp") + "." + string(c.body)))
		return hex.EncodeToString(mac.Sum(nil)) == c.header.Get("X-DIMO-Signature")
	}
	require.True(t, signed(send("/b", 142, "no call"), made.SigningSecret))
	var rotated struct{ SigningSecret string }
	api("POST", hook+"/rotate-secret", "", &rotated)
	require.NotEqual(t, made.SigningSecret, rotated.SigningSecret)
	require.Eventually(t, func() bool { return signed(send("/b", 142, "no call"), rotated.SigningSecret) },
		10*time.Second, 100*time.Millisecond, "a new signing secret is not used")

	// The endpoint fails: the webhook is switched off, and stays off when the
	// endpoint is back, until its owner switches it on.
	down.Store(true)
	require.Eventually(t, func() bool {
		publishSignal(t, js, car, "speed", 142)
		return status() == "failed"
	}, 15*time.Second, 200*time.Millisecond, "failing deliveries don't switch the webhook off")
	api("POST", hook+"/subscribe/did:dimo:vehother", "", nil) // as the periodic refresh does, vt reads all webhooks again
	time.Sleep(time.Second)
	down.Store(false)
	before = len(got("/b"))
	publishSignal(t, js, car, "speed", 142)
	time.Sleep(time.Second)
	require.Len(t, got("/b"), before, "a webhook that is off was called")
	require.Equal(t, "failed", status())

	api("PUT", hook, `{"status":"enabled"}`, nil)
	time.Sleep(time.Second)
	require.Len(t, got("/b"), before, "what came while it was off is not sent later")
	send("/b", 142, "it isn't called after it was switched on again")
	require.Equal(t, "enabled", status())

	// A short failure is forgotten by the next delivery that succeeds. Two
	// failures of the three that switch it off, again and again:
	for range 3 {
		down.Store(true)
		for range 2 {
			before = len(got("/b"))
			publishSignal(t, js, car, "speed", 142)
			require.Eventually(t, func() bool { return len(got("/b")) > before }, 10*time.Second, 20*time.Millisecond)
		}
		down.Store(false)
		send("/b", 142, "no call")
		time.Sleep(1500 * time.Millisecond) // the count is written every second
	}
	require.Equal(t, "enabled", status(), "failures add up over deliveries that succeeded")
}
