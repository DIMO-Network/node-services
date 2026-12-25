package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/app"
	"github.com/DIMO-Network/node-services/vt/internal/config"
	"github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/DIMO-Network/node-services/vt/tests"
	"github.com/DIMO-Network/server-garage/pkg/env"
	natsserver "github.com/nats-io/nats-server/v2/server"
	nc "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// node is a running vt with the settings it has by default, for tests with more
// than one owner.
type node struct {
	t   *testing.T
	tc  *TestServices
	app *app.Servers
	js  jetstream.JetStream

	endpoint *httptest.Server
	hang     chan struct{} // calls to a path with "hang" stay open until it is closed
	release  func()        // closes it
	refuses  atomic.Bool   // every call is answered 400
	mu       sync.Mutex
	calls    map[string][]time.Time // by path
	last     map[string]sentCall    // the last of them
}

type sentCall struct {
	header http.Header
	body   string
}

func startNode(t *testing.T, change ...func(*config.Settings)) *node {
	t.Helper()
	tc := GetTestServices(t)
	// JetStreamMaxStore: the streams' limits are for a node's volume, and by default the
	// server lets them have no more than this machine's free disk.
	server, err := natsserver.NewServer(&natsserver.Options{Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), JetStreamMaxStore: 1 << 40, NoLog: true, NoSigs: true})
	require.NoError(t, err)
	server.Start()
	require.True(t, server.ReadyForConnections(10*time.Second))
	t.Cleanup(func() { server.Shutdown(); server.WaitForShutdown() })

	settings, err := env.LoadSettings[config.Settings]("")
	require.NoError(t, err)
	shared := tc.Settings
	settings.Port, settings.MonPort, settings.PublicURL, settings.DID, settings.KeyFile = shared.Port, shared.MonPort, shared.PublicURL, shared.DID, shared.KeyFile
	settings.IdentityIssuer, settings.IdentityJWKSURL, settings.DauthURL, settings.OrgHostURL = shared.IdentityIssuer, shared.IdentityJWKSURL, shared.DauthURL, shared.OrgHostURL
	settings.DB, settings.WebhookAllowedCIDRs = shared.DB, shared.WebhookAllowedCIDRs
	settings.Cache.DebounceTime = 100 * time.Millisecond
	settings.MaxWebhookFailureCount = 5
	settings.APIRateLimitRPS = 0
	settings.NATS.Mode, settings.NATS.URL = "exclusive", server.ClientURL()
	for _, c := range change {
		c(&settings)
	}
	require.NoError(t, settings.Validate())

	n := &node{t: t, tc: tc, hang: make(chan struct{}), calls: map[string][]time.Time{}, last: map[string]sentCall{}}
	n.app, err = app.CreateServers(t.Context(), &settings, zerolog.New(os.Stdout).Level(zerolog.ErrorLevel))
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	var running sync.WaitGroup
	running.Go(func() {
		if err := n.app.NATSClient.PullLoop(ctx, n.app.NATSSignalConsumer, settings.MaxInFlight, n.app.NATSListener.HandleSignalPayload); err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("nats pull loop: %v", err)
		}
	})
	running.Go(func() { _ = n.app.Dispatcher.Run(ctx) })
	running.Go(func() { _ = n.app.AuditQueue.Run(ctx) })
	n.endpoint = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if string(body) == `{"verification": "test"}` {
			_, _ = w.Write([]byte("token"))
			return
		}
		n.mu.Lock()
		n.calls[r.URL.Path] = append(n.calls[r.URL.Path], time.Now())
		n.last[r.URL.Path] = sentCall{r.Header.Clone(), string(body)}
		n.mu.Unlock()
		if strings.Contains(r.URL.Path, "hang") {
			<-n.hang
		}
		if n.refuses.Load() {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	n.release = sync.OnceFunc(func() { close(n.hang) })
	t.Cleanup(func() {
		n.release()
		cancel()
		running.Wait()
		_ = n.app.NATSClient.Close()
		n.endpoint.Close()
	})
	conn, err := nc.Connect(server.ClientURL())
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	n.js, err = jetstream.New(conn)
	require.NoError(t, err)
	return n
}

// owner is a new DID that may read every vehicle's data from since on.
func (n *node) owner(since time.Time) *developer {
	did := tests.RandomDID(n.t)
	n.tc.OrgHost.SetAccess(did, true)
	n.tc.OrgHost.SetWindow(did, delegation.Window{From: &since}.Set())
	return n.tc.Auth.NewDeveloper(n.t, did, publicURL)
}

func (n *node) api(d *developer, method, path string, body any) string {
	n.t.Helper()
	b, err := json.Marshal(body)
	require.NoError(n.t, err)
	req, err := newRequest(n.t.Context(), method, path, strings.NewReader(string(b)))
	require.NoError(n.t, err)
	req.Header.Set("Content-Type", "application/json")
	d.Authorize(n.t, req)
	resp, err := n.app.Application.Test(req, -1)
	require.NoError(n.t, err)
	answer, err := io.ReadAll(resp.Body)
	require.NoError(n.t, err)
	require.NoError(n.t, resp.Body.Close())
	require.Less(n.t, resp.StatusCode, 300, string(answer))
	return string(answer)
}

// webhook makes one that calls path for car.
func (n *node) webhook(d *developer, metric, condition, path, car string) (made struct{ ID, SigningSecret string }) {
	n.t.Helper()
	require.NoError(n.t, json.Unmarshal([]byte(n.api(d, http.MethodPost, "/v1/webhooks", map[string]any{
		"service": "signals", "metricName": metric, "condition": condition, "targetURL": n.endpoint.URL + path, "verificationToken": "token",
	})), &made))
	n.api(d, http.MethodPost, "/v1/webhooks/"+made.ID+"/subscribe/"+car, nil)
	return made
}

// send publishes one reading and waits until vt is done with it.
func (n *node) send(car string, data vss.SignalData) {
	n.t.Helper()
	body, err := json.Marshal(vss.PackSignals(cloudevent.CloudEventHeader{Subject: car, Source: "s", ID: tests.RandomDID(n.t)}, []vss.Signal{{Data: data}}))
	require.NoError(n.t, err)
	_, err = n.js.Publish(n.t.Context(), nats.SignalSubject(data.Name), body)
	require.NoError(n.t, err)
	require.Eventually(n.t, func() bool {
		cons, err := n.js.Consumer(n.t.Context(), "DIMO_SIGNALS", "triggers-signals")
		return err == nil && cons.CachedInfo().NumPending == 0 && cons.CachedInfo().NumAckPending == 0
	}, 10*time.Second, 10*time.Millisecond)
}

func (n *node) called(path string) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.calls[path])
}

// settle waits for the refresh after a change, or for calls and what is kept of them.
func settle() { time.Sleep(700 * time.Millisecond) }

func place(at time.Time, latitude float64) vss.SignalData {
	return vss.SignalData{Name: "currentLocationCoordinates", Timestamp: at, ValueLocation: vss.Location{Latitude: latitude, Longitude: 1}}
}

// Somebody whose grant begins now makes webhooks that compare the place before with
// different ones. None of them says anything about the place that another owner's
// webhook sent before.
func TestPreviousValueIsNotAnotherOwners(t *testing.T) {
	t.Parallel()
	n := startNode(t)
	const car, metric = "did:dimo:vehprevious", "vss.currentLocationCoordinates"
	now := time.Now()
	n.webhook(n.owner(now.Add(-24*time.Hour)), metric, "value.latitude != previousValue.latitude", "/first", car)
	settle()
	n.send(car, place(now.Add(-time.Hour), 48.137))
	require.Eventually(t, func() bool { return n.called("/first") == 1 }, 10*time.Second, 10*time.Millisecond)
	settle()

	next := n.owner(now)
	for i, latitude := range []float64{40, 48, 48.13, 48.14, 50} {
		n.webhook(next, metric, fmt.Sprintf("value.latitude > 0.0 && previousValue.latitude > %f", latitude), fmt.Sprintf("/above%d", i), car)
		n.webhook(next, metric, fmt.Sprintf("value.latitude > 0.0 && previousValue.latitude <= %f", latitude), fmt.Sprintf("/below%d", i), car)
	}
	settle()
	n.send(car, place(time.Now(), 1))
	settle()
	for i := range 5 {
		require.Equal(t, [2]int{0, 1}, [2]int{n.called(fmt.Sprintf("/above%d", i)), n.called(fmt.Sprintf("/below%d", i))}, "as if there had been no place before")
	}
}

// Two owners have the same webhook on a vehicle. One has another webhook as well
// that is called for every reading, and that changes nothing for the other.
func TestOwnersDoNotChangeEachOthersPreviousValue(t *testing.T) {
	t.Parallel()
	n := startNode(t)
	const car = "did:dimo:vehneighbours"
	a, b := n.owner(time.Now().Add(-time.Hour)), n.owner(time.Now().Add(-time.Hour))
	n.webhook(a, "vss.speed", "value > 50 && previousValue <= 50", "/a", car)
	n.webhook(b, "vss.speed", "value > 50 && previousValue <= 50", "/b", car)
	n.webhook(b, "vss.speed", "value >= 0", "/b-every", car)
	settle()
	for i, speed := range []float64{60, 40, 70} {
		n.send(car, vss.SignalData{Name: "speed", Timestamp: time.Now(), ValueNumber: speed})
		require.Eventually(t, func() bool { return n.called("/b-every") == i+1 }, 10*time.Second, 10*time.Millisecond)
		settle()
	}
	require.Equal(t, 2, n.called("/b"), "40 was sent to it in between")
	require.Equal(t, 1, n.called("/a"), "it was only sent 60")
}

// vt tells the org host which of its questions a reading is the reason for.
func TestReadingsAskInTheBackground(t *testing.T) {
	t.Parallel()
	n := startNode(t)
	did := tests.RandomDID(t)
	n.tc.OrgHost.SetAccess(did, true)
	d := n.tc.Auth.NewDeveloper(t, did, publicURL)
	n.webhook(d, "vss.speed", "value > 50", "/background", "did:dimo:vehbackground")
	require.Equal(t, []bool{false}, n.tc.OrgHost.Asked(did), "its owner subscribed")
	settle()
	for i, speed := range []float64{20, 70} {
		n.send("did:dimo:vehbackground", vss.SignalData{Name: "speed", Timestamp: time.Now(), ValueNumber: speed})
		require.Len(t, n.tc.OrgHost.Asked(did), 1+i, "asked once a condition is met")
	}
	require.Equal(t, []bool{false, true}, n.tc.OrgHost.Asked(did))
}

// While an endpoint hangs, grants end. The calls that wait behind it are looked at
// again before they are sent: none goes out without a grant, and another owner's, with
// a grant, all do.
func TestCallsThatWaitedAreCheckedAgain(t *testing.T) {
	t.Parallel()
	n := startNode(t, func(s *config.Settings) {
		s.GrantCacheTTL, s.Dispatcher.RecheckAfter = 300*time.Millisecond, 600*time.Millisecond
		s.Dispatcher.Workers = 2
	})
	car := "did:dimo:vehwaited"
	type app struct {
		did  string
		sent string
	}
	var apps []app
	for _, name := range []string{"former", "present"} {
		did := tests.RandomDID(t)
		n.tc.OrgHost.SetAccess(did, true)
		d := n.tc.Auth.NewDeveloper(t, did, publicURL)
		n.webhook(d, "vss.fuel", "value > 0", "/hang-"+name, car)
		n.webhook(d, "vss.speed", "value > 0", "/"+name, car)
		apps = append(apps, app{did, "/" + name})
	}
	settle()
	reading := func(name string) { n.send(car, vss.SignalData{Name: name, Timestamp: time.Now(), ValueNumber: 5}) }
	for range 3 { // more than there are workers
		reading("fuel")
	}
	for range 4 {
		reading("speed")
	}
	require.Zero(t, n.called("/former")+n.called("/present"), "all wait")
	n.tc.OrgHost.SetAccess(apps[0].did, false)
	time.Sleep(700 * time.Millisecond)
	n.release()
	require.Eventually(t, func() bool { return n.called("/present") == 4 }, 10*time.Second, 10*time.Millisecond)
	settle()
	require.Zero(t, n.called("/former"), "sent after the grant was gone")
}

// What a reading's question left at vt says nothing to the owner either: vt asks the
// org host again for the API, and takes a grant that is made for it soon, however long
// it remembers refusals for deliveries.
func TestTheAPIAsksForItself(t *testing.T) {
	t.Parallel()
	n := startNode(t)
	did, car := tests.RandomDID(t), "did:dimo:vehasks"
	n.tc.OrgHost.SetAccess(did, true)
	d := n.tc.Auth.NewDeveloper(t, did, publicURL)
	made := n.webhook(d, "vss.speed", "value > 0", "/asks", car)
	other := n.webhook(d, "vss.speed", "value > 99", "/asks-other", "did:dimo:vehasks2")
	settle()
	n.tc.OrgHost.SetAccess(did, false)
	subscribe := func(hook, car string) int {
		t.Helper()
		req, err := newRequest(t.Context(), http.MethodPost, "/v1/webhooks/"+hook+"/subscribe/"+car, nil)
		require.NoError(t, err)
		d.Authorize(t, req)
		resp, err := n.app.Application.Test(req, -1)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
		return resp.StatusCode
	}
	n.send(car, vss.SignalData{Name: "speed", Timestamp: time.Now(), ValueNumber: 5})
	asked := n.tc.OrgHost.Asked(did)
	require.Equal(t, []bool{false, false, true}, asked)
	require.Zero(t, n.called("/asks"))

	const next = "did:dimo:vehasks3"
	require.Equal(t, http.StatusForbidden, subscribe(made.ID, next))
	require.Equal(t, http.StatusForbidden, subscribe(made.ID, next))
	require.Len(t, n.tc.OrgHost.Asked(did), 4, "asked once, and remembered")
	n.tc.OrgHost.SetAccess(did, true)
	require.Eventually(t, func() bool { return subscribe(made.ID, next) == http.StatusCreated }, access.DefaultRefusalTTL+5*time.Second, 200*time.Millisecond)

	// The deliveries' refusal is there still, and the API doesn't answer from it.
	before := len(n.tc.OrgHost.Asked(did))
	n.send(car, vss.SignalData{Name: "speed", Timestamp: time.Now(), ValueNumber: 6})
	require.Len(t, n.tc.OrgHost.Asked(did), before)
	require.Zero(t, n.called("/asks"))
	require.Equal(t, http.StatusCreated, subscribe(other.ID, car))
}

// One owner has a hundred webhooks at addresses that never answer, and readings for
// all of them. Another owner's calls come in their usual time.
func TestAnOwnerWithHangingEndpointsHoldsUpNobody(t *testing.T) {
	t.Parallel()
	n := startNode(t)
	hanging, other := n.owner(time.Now().Add(-time.Hour)), n.owner(time.Now().Add(-time.Hour))
	for i := range 100 {
		n.webhook(hanging, "vss.speed", "value > 0", fmt.Sprintf("/hang%d", i), "did:dimo:vehhang")
	}
	n.webhook(other, "vss.speed", "value > 0", "/works", "did:dimo:vehworks")
	n.webhook(other, "vss.speed", "value > 0", "/works-too", "did:dimo:vehhang")
	settle()
	for i := range 20 {
		reading := vss.SignalData{Name: "speed", Timestamp: time.Now(), ValueNumber: 5}
		n.send("did:dimo:vehhang", reading)
		sent := time.Now()
		n.send("did:dimo:vehworks", reading)
		require.Eventually(t, func() bool { return n.called("/works") == i+1 && n.called("/works-too") == i+1 }, 2*time.Second, 5*time.Millisecond, "reading %d", i)
		require.Less(t, time.Since(sent), 2*time.Second)
	}
	require.NotContains(t, n.api(other, http.MethodGet, "/v1/webhooks", nil), `"failed"`)
}
