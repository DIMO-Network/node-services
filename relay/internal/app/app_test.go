package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/defaultmodule"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
	"github.com/DIMO-Network/node-services/internal/pgtest"

	"github.com/DIMO-Network/node-services/relay/internal/api"
	"github.com/DIMO-Network/node-services/relay/internal/checks"
	"github.com/DIMO-Network/node-services/relay/internal/deliver"
	"github.com/DIMO-Network/node-services/relay/internal/links"
	"github.com/DIMO-Network/node-services/relay/internal/metrics"
	"github.com/DIMO-Network/node-services/relay/internal/nodes"
	"github.com/DIMO-Network/node-services/relay/internal/worldtest"
)

const (
	topic = "topic.device.signals"
	acme  = "https://nodes.acme.com"
)

var did, wallet = worldtest.DID, worldtest.Wallet

type clock struct{ ahead atomic.Int64 }

func (c *clock) now() time.Time { return time.Now().Add(time.Duration(c.ahead.Load())) }

// relayed is one worker over real links, with a din that takes everything.
type relayed struct {
	t     *testing.T
	w     *worldtest.World
	a     *App
	clock *clock
	prod  *kgo.Client
	kafka []kgo.Opt
	stop  func() // ends the delivery
	mu    sync.Mutex
	got   []float64
	down  atomic.Bool // the node answers 502
}

func newRelayed(t *testing.T) *relayed {
	t.Helper()
	r := &relayed{t: t, w: worldtest.New(t), clock: &clock{}}
	store, err := links.Open(t.Context(), pgtest.URL(t), links.Limits{PerNode: 10, Total: 10})
	require.NoError(t, err)
	t.Cleanup(store.Close)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	r.w.SetNodes(worldtest.Node{ID: "acme", Hostname: "nodes.acme.com", ConnectCode: "c"})
	list := &nodes.List{URL: r.w.NodeControl.URL, HTTP: http.DefaultClient, Now: time.Now}
	require.NoError(t, list.Refresh(t.Context()))
	r.a = &App{store: store, log: log, set: &links.Set{Store: store, Nodes: list, Now: r.clock.now},
		directory: &links.Directory{URL: r.w.Directory.URL, HTTP: http.DefaultClient, Store: store, Log: log},
		identity:  &checks.Identity{URL: r.w.Identity.URL, HTTP: http.DefaultClient},
		grants:    &checks.Grants{OrgHost: r.w.OrgHost.URL, HTTP: http.DefaultClient, Token: func(context.Context) (string, error) { return "tok", nil }, Key: must(dpop.GenerateKey())}}
	r.w.SetGrants(did("car"), worldtest.Grant(did("me"), did("car")))
	r.w.PublishAddress(did("car"), acme)
	r.w.SetOwner(1, wallet(1))
	require.NoError(t, r.a.directory.Follow(t.Context()))
	_, _, err = store.Connect(t.Context(), links.Link{TokenID: 1, VehicleDID: did("car"), NodeID: "acme", Address: acme, Controller: did("me"), Owner: wallet(1)})
	require.NoError(t, err)
	require.NoError(t, r.a.set.Reload(t.Context()))
	time.Sleep(2 * time.Millisecond) // Kafka's times are whole milliseconds

	din := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, q *http.Request) {
		if r.down.Load() {
			http.Error(rw, "down", http.StatusBadGateway)
			return
		}
		var events []struct {
			Data struct{ Signals []struct{ Value float64 } }
		}
		assert.NoError(t, json.NewDecoder(q.Body).Decode(&events))
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, e := range events {
			r.got = append(r.got, e.Data.Signals[0].Value)
		}
	}))
	t.Cleanup(din.Close)
	kafka, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(1, topic))
	require.NoError(t, err)
	t.Cleanup(kafka.Close)
	r.prod, err = kgo.NewClient(kgo.SeedBrokers(kafka.ListenAddrs()...))
	require.NoError(t, err)
	t.Cleanup(r.prod.Close)
	defs, _, err := defaultmodule.LoadSignalAndEventNameMap()
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	d := &deliver.Din{URL: din.URL, Client: http.DefaultClient}
	worker := &deliver.Worker{NodeID: "acme", RelayDID: did("relay"), ChainID: 137, Contract: contract, Defs: defs, Routes: r.a.set,
		Signer: provenance.Signer{Key: key, KID: did("relay") + "#signing"}, Din: func() (*deliver.Din, error) { return d, nil },
		Delivered: func(string) {}, Backoff: func(int) time.Duration { return time.Millisecond },
		Limits: deliver.DefaultLimits, GrantHold: time.Minute, GiveUp: 72 * time.Hour, Now: time.Now, Log: log}
	since, ok := r.a.set.Earliest("acme")
	if !ok { // no owner pass or address check has to have run for that
		t.Fatal("the vehicle isn't routed")
	}
	worker.Kafka, err = kgo.NewClient(append(worker.KafkaOpts(since, topic), kgo.SeedBrokers(kafka.ListenAddrs()...), kgo.FetchMaxWait(20*time.Millisecond))...)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = worker.Run(ctx) }()
	r.kafka = []kgo.Opt{kgo.SeedBrokers(kafka.ListenAddrs()...), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart())}
	r.stop = sync.OnceFunc(func() { cancel(); <-done; worker.Kafka.Close() })
	t.Cleanup(r.stop)
	return r
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// grantPass is what the leader does every five minutes, and what each pod does after
// it.
func (r *relayed) grantPass() error {
	r.t.Helper()
	err := checks.GrantPass(r.t.Context(), r.a.store, r.a.grants, time.Millisecond, noGrantLimit)
	require.NoError(r.t, r.a.set.Reload(r.t.Context()))
	time.Sleep(2 * time.Millisecond) // Kafka's times are whole milliseconds
	return err
}

func (r *relayed) produce(speed float64) {
	r.t.Helper()
	key := "did:erc721:137:" + contract + ":1"
	h := cloudevent.CloudEventHeader{SpecVersion: "1.0", ID: rand.Text(), Source: "s", Producer: "p", Subject: key, Time: time.Now(), Type: cloudevent.TypeSignals}
	v, err := json.Marshal(vss.PackSignals(h, []vss.Signal{{Data: vss.SignalData{Timestamp: h.Time, Name: "speed", ValueNumber: speed}}}))
	require.NoError(r.t, err)
	require.NoError(r.t, r.prod.ProduceSync(r.t.Context(), &kgo.Record{Topic: topic, Key: []byte(key), Value: v}).FirstErr())
}

func (r *relayed) taken() []float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]float64{}, r.got...)
}

func (r *relayed) arrives(want ...float64) {
	r.t.Helper()
	require.Eventually(r.t, func() bool { return assert.ObjectsAreEqual(want, r.taken()) }, 10*time.Second, 10*time.Millisecond, "%v", want)
}

// built is the relay as New puts it together, for the servers of w.
func built(t *testing.T, w *worldtest.World, opts ...Option) *App {
	t.Helper()
	return builtWith(t, w, func(*Settings) {}, opts...)
}

func builtWith(t *testing.T, w *worldtest.World, change func(*Settings), opts ...Option) *App {
	t.Helper()
	keys := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(rw, `{"keys":[]}`) }))
	t.Cleanup(keys.Close)
	s := settings(t)
	s.DatabaseURL, s.DauthJWKSURL, s.SessionJWKSURL = pgtest.URL(t), keys.URL, keys.URL
	s.NodeControlURL, s.IdentityURL, s.DirectoryURL, s.OrgHostURL = w.NodeControl.URL, w.Identity.URL, w.Directory.URL, w.OrgHost.URL
	change(&s)
	a, err := New(t.Context(), s, slog.New(slog.NewTextHandler(io.Discard, nil)), opts...)
	require.NoError(t, err)
	t.Cleanup(a.store.Close)
	return a
}

// A pod is ready once it has read the links, and while its database answers.
func TestReady(t *testing.T) {
	w := worldtest.New(t)
	a := built(t, w)
	ready := func() int {
		rec := httptest.NewRecorder()
		a.Ops.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
		return rec.Code
	}
	assert.Equal(t, http.StatusServiceUnavailable, ready())
	require.NoError(t, a.set.Reload(t.Context()))
	assert.Equal(t, http.StatusOK, ready())
	a.store.Close()
	assert.Equal(t, http.StatusServiceUnavailable, ready())
}

// What New gives a delivery and the leader is what the README says.
func TestNew_ProductionsLimits(t *testing.T) {
	a := built(t, worldtest.New(t))
	w := a.manager.Worker("acme")
	assert.Equal(t, 72*time.Hour, w.GiveUp, "as long as Kafka keeps it")
	assert.Equal(t, 5*time.Minute, w.GrantHold)
	assert.Equal(t, deliver.DefaultLimits, w.Limits)
	assert.Equal(t, 24*time.Hour, noGrantLimit)
	assert.Equal(t, time.Second, links.ReloadEvery, "the README's 3 seconds rest on it")
	assert.Equal(t, uint64(137), w.ChainID)
	assert.Equal(t, contract, w.Contract)
	assert.Equal(t, intervals{feed: time.Second, sweep: time.Hour, owners: 10 * time.Minute, grants: 5 * time.Minute, tidy: 10 * time.Minute, lead: 10 * time.Second, retry: time.Minute}, a.every)
	assert.Equal(t, 24*time.Hour, goneAfter)
	assert.Equal(t, 30*24*time.Hour, keepStopped)
}

// The numbers of vehicles from the settings are what the store holds to.
func TestNew_VehicleLimits(t *testing.T) {
	for what, c := range map[string]struct {
		perNode, total int
		node           string // of the second vehicle
		want           error
	}{
		"a node": {1, 10, "acme", links.ErrNodeFull},
		"all":    {10, 1, "b", links.ErrRelayFull},
	} {
		t.Run(what, func(t *testing.T) {
			a := builtWith(t, worldtest.New(t), func(s *Settings) { s.MaxPerNode, s.MaxTotal = c.perNode, c.total })
			l := links.Link{TokenID: 1, VehicleDID: did("car"), NodeID: "acme", Address: acme, Controller: did("me"), Owner: wallet(1)}
			_, _, err := a.store.Connect(t.Context(), l)
			require.NoError(t, err)
			l.TokenID, l.VehicleDID, l.NodeID = 2, did("car2"), c.node
			_, _, err = a.store.Connect(t.Context(), l)
			assert.ErrorIs(t, err, c.want)
		})
	}
}

// lines is a log that a test reads while it is written.
type lines struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Tidying up is three things: rows stopped for over 30 days and proofs past their
// time go, and nodes that are gone are looked for. One that fails holds up neither
// of the others.
func TestLead_TidiesUp(t *testing.T) {
	const never = time.Hour
	w := worldtest.New(t)
	w.SetOwner(1, wallet(1)) // or the check of the owners, which runs as well, stops it
	w.SetNodes()             // no node at all while a vehicle is connected: looking for gone ones says so
	log := &lines{}
	var url string
	a := builtWith(t, w, func(s *Settings) { url = s.DatabaseURL }, func(a *App) {
		a.every = intervals{feed: never, sweep: never, owners: never, grants: never, tidy: 20 * time.Millisecond, lead: 20 * time.Millisecond, retry: 20 * time.Millisecond}
		a.log = slog.New(slog.NewTextHandler(log, nil))
	})
	require.NoError(t, a.manager.Nodes.Refresh(t.Context()))
	db, err := pgx.Connect(t.Context(), url)
	require.NoError(t, err)
	defer func() { _ = db.Close(context.Background()) }()
	for token, stopped := range map[uint64]string{1: "", 2: "29 days", 3: "31 days"} {
		_, _, err := a.store.Connect(t.Context(), links.Link{TokenID: token, VehicleDID: did(fmt.Sprint("car", token)), NodeID: "acme", Address: acme, Controller: did("me"), Owner: wallet(1)})
		require.NoError(t, err)
		if stopped != "" {
			_, err = db.Exec(t.Context(), `UPDATE links SET state = 'stopped', updated_at = now() - $2::interval WHERE token_id = $1`, token, stopped)
			require.NoError(t, err)
		}
	}
	require.NoError(t, a.store.UseProof(t.Context(), "key", "old", -time.Minute))
	require.NoError(t, a.store.UseProof(t.Context(), "key", "new", time.Hour))

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); a.lead(ctx) }()
	defer func() { cancel(); <-done }()
	require.Eventually(t, func() bool {
		var linked, proofs string
		require.NoError(t, db.QueryRow(t.Context(), `SELECT (SELECT string_agg(token_id::text, ',' ORDER BY token_id) FROM links), (SELECT string_agg(jti, ',') FROM proofs)`).Scan(&linked, &proofs))
		return linked == "1,2" && proofs == "new" && strings.Contains(log.String(), "node-control lists no node")
	}, 5*time.Second, 20*time.Millisecond)
}

// The leader does each of its jobs, by itself.
func TestLead_DoesEachJob(t *testing.T) {
	const soon, never = 20 * time.Millisecond, time.Hour
	for job, c := range map[string]struct {
		every intervals
		cause func(w *worldtest.World, s *links.Store)
		want  func(l links.Link) bool
	}{
		"the owners": {intervals{feed: never, sweep: never, owners: soon, grants: never, tidy: never}, func(w *worldtest.World, _ *links.Store) { w.SetOwner(1, wallet(2)) },
			func(l links.Link) bool { return l.Reason == links.OwnerChanged }},
		"the feed": {intervals{feed: soon, sweep: never, owners: never, grants: never, tidy: never}, func(w *worldtest.World, _ *links.Store) { w.PublishAddress(did("car"), "") },
			func(l links.Link) bool { return l.Address == "" }},
		"every document": {intervals{feed: never, sweep: soon, owners: never, grants: never, tidy: never}, func(w *worldtest.World, _ *links.Store) { w.PublishAddress(did("car"), "") },
			func(l links.Link) bool { return l.Address == "" }},
		"the grants": {intervals{feed: never, sweep: never, owners: never, grants: soon, tidy: never}, func(w *worldtest.World, _ *links.Store) { w.SetGrants(did("car")) },
			func(l links.Link) bool { return l.RefusedSince != nil }},
	} {
		t.Run(job, func(t *testing.T) {
			w := worldtest.New(t)
			w.PublishAddress(did("car"), acme)
			w.SetOwner(1, wallet(1))
			w.SetGrants(did("car"), worldtest.Grant(did("me"), did("car")))
			c.every.lead, c.every.retry = soon, soon
			a := built(t, w, func(a *App) { a.every = c.every })
			a.grants.Token = func(context.Context) (string, error) { return "tok", nil }
			require.NoError(t, a.directory.Follow(t.Context()))
			_, _, err := a.store.Connect(t.Context(), links.Link{TokenID: 1, VehicleDID: did("car"), NodeID: "acme", Address: acme, Controller: did("me"), Owner: wallet(1)})
			require.NoError(t, err)
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() { defer close(done); a.lead(ctx) }()
			defer func() { cancel(); <-done }()
			link := func() links.Link {
				all, err := a.store.All(t.Context())
				require.NoError(t, err)
				return all[0]
			}
			time.Sleep(10 * soon) // each job was done once, also those that are due in an hour
			require.False(t, c.want(link()))
			c.cause(w, a.store)
			require.Eventually(t, func() bool { return c.want(link()) }, 5*time.Second, soon)
		})
	}
}

// identity-api, the directory or the org host is down for 61 minutes: nothing is sent, and
// nothing is skipped. When it is back everything arrives.
func TestChecks_PauseWhenBlind(t *testing.T) {
	for what, check := range map[string]func(r *relayed) error{
		"identity":  func(r *relayed) error { return checks.OwnerPass(r.t.Context(), r.a.store, r.a.identity) },
		"directory": func(r *relayed) error { return r.a.directory.Follow(r.t.Context()) },
		"orghost":   func(r *relayed) error { return r.grantPass() },
	} {
		t.Run(what, func(t *testing.T) {
			r := newRelayed(t)
			r.produce(1)
			r.arrives(1)
			r.w.Down(what, true)
			require.Error(t, check(r))
			r.clock.ahead.Store(int64(61 * time.Minute)) // so the last reload is old, and the checks with it
			r.produce(2)
			r.produce(3)
			time.Sleep(300 * time.Millisecond)
			assert.Equal(t, []float64{1}, r.taken())
			r.w.Down(what, false)
			require.NoError(t, check(r))
			require.NoError(t, r.a.set.Reload(t.Context()))
			r.arrives(1, 2, 3)
		})
	}
}

// Sold: the owner pass stops it, and what is driven after that is nobody's to
// send.
func TestOwnerCheck_StopsOnSale(t *testing.T) {
	r := newRelayed(t)
	r.produce(1)
	r.arrives(1)
	r.w.SetOwner(1, wallet(2))
	require.NoError(t, checks.OwnerPass(t.Context(), r.a.store, r.a.identity))
	require.NoError(t, r.a.set.Reload(t.Context()))
	r.produce(2)
	time.Sleep(300 * time.Millisecond)
	assert.Equal(t, []float64{1}, r.taken())
}

// The driver takes the permission back and changes nothing else, and the node goes on
// taking whatever comes. The relay stops by itself, on each pod and after a restart
// too. When the permission is given again the data comes again, less what was
// recorded without it.
func TestGrantPass_NodeThatDoesNotAsk(t *testing.T) {
	r := newRelayed(t)
	require.NoError(t, r.grantPass())
	r.produce(1)
	r.arrives(1)
	r.w.SetGrants(did("car"), worldtest.Revoked(did("me"), did("car")))
	require.NoError(t, r.grantPass())
	r.produce(2)
	time.Sleep(300 * time.Millisecond)
	assert.Equal(t, []float64{1}, r.taken())

	other := &links.Set{Store: r.a.store, Nodes: r.a.set.Nodes} // another pod, or this one started again
	require.NoError(t, other.Reload(t.Context()))
	_, ok := other.ByToken("acme", 1)
	assert.False(t, ok)
	assert.Equal(t, 1.0, testutil.ToFloat64(metrics.Links.WithLabelValues("no-grant")))

	r.down.Store(true) // so that what is recorded now is still in Kafka when there is a grant again
	r.produce(3)
	r.w.SetGrants(did("car"), worldtest.Revoked(did("me"), did("car")), worldtest.Grant(did("me"), did("car")))
	require.NoError(t, r.grantPass())
	r.down.Store(false)
	r.produce(4)
	r.arrives(1, 4)
	assert.Zero(t, testutil.ToFloat64(metrics.Links.WithLabelValues("no-grant")))
}

// The node is off node-control's list for some seconds, until the manager looks: a
// restore, or a short answer. Its delivery runs on meanwhile, and neither what it
// has in hand nor what comes then is passed over.
func TestNodeOffTheListForAMoment(t *testing.T) {
	r := newRelayed(t)
	r.produce(0)
	r.arrives(0)
	r.down.Store(true)
	want := []float64{0}
	for i := range 20 {
		r.produce(float64(i + 1))
		want = append(want, float64(i+1))
	}
	time.Sleep(100 * time.Millisecond)
	for _, listed := range [][]worldtest.Node{{{ID: "spare", Hostname: "nodes.spare.com", ConnectCode: "c"}}, {}, {{ID: "acme", Hostname: "nodes.acme.com"}}} {
		r.w.SetNodes(listed...)
		_ = r.a.set.Nodes.Refresh(t.Context()) // the last one is an entry without its code
		_, ok := r.a.set.Nodes.Get("acme")
		require.False(t, ok)
		time.Sleep(100 * time.Millisecond)
		r.produce(float64(len(want)))
		want = append(want, float64(len(want)))
		time.Sleep(100 * time.Millisecond)
	}
	r.w.SetNodes(worldtest.Node{ID: "acme", Hostname: "nodes.acme.com", ConnectCode: "c"})
	require.NoError(t, r.a.set.Nodes.Refresh(t.Context()))
	r.down.Store(false)
	r.arrives(want...)
}

func TestGoneNodes(t *testing.T) {
	r := newRelayed(t)
	c := &clock{}
	list := r.a.set.Nodes
	groups := deliver.Groups{Kafka: r.kafka}
	g := &goneNodes{list: list, now: c.now, groups: groups, log: r.a.log}
	r.produce(1) // so that there is a group
	r.arrives(1)
	inKafka := func() []string {
		got, err := groups.Nodes(t.Context())
		require.NoError(t, err)
		return got
	}
	require.Eventually(t, func() bool { return len(inKafka()) == 1 }, 5*time.Second, 5*time.Millisecond)
	state := func() string {
		require.NoError(t, g.stop(t.Context(), r.a.store))
		all, err := r.a.store.All(t.Context())
		require.NoError(t, err)
		return fmt.Sprint(all[0].State, " ", all[0].Reason)
	}
	spare := worldtest.Node{ID: "spare", Hostname: "nodes.spare.com", ConnectCode: "c"}
	listed := func(n ...worldtest.Node) {
		r.w.SetNodes(append(n, spare)...)
		require.NoError(t, list.Refresh(t.Context()))
	}
	assert.Equal(t, "linked ", state())
	// node-control lost all of its nodes: that is no reason to stop anything.
	r.w.SetNodes()
	require.NoError(t, list.Refresh(t.Context()))
	for range 2 {
		require.ErrorContains(t, g.stop(t.Context(), r.a.store), "lists no node")
		c.ahead.Add(int64(48 * time.Hour))
	}
	c.ahead.Store(0)
	require.NoError(t, r.a.set.Reload(t.Context()))
	assert.Equal(t, 1.0, testutil.ToFloat64(metrics.Links.WithLabelValues("node-unlisted")), "for the alert")
	// Its entry makes no sense: it is on the list all the same.
	r.w.SetNodes(worldtest.Node{ID: "acme", Hostname: "nodes.acme.com"}, spare)
	require.Error(t, list.Refresh(t.Context()))
	assert.Equal(t, "linked ", state())
	c.ahead.Store(int64(48 * time.Hour))
	assert.Equal(t, "linked ", state())
	c.ahead.Store(0)
	listed()
	assert.Equal(t, "linked ", state(), "just now")
	c.ahead.Store(int64(23 * time.Hour))
	assert.Equal(t, "linked ", state())
	// Back for a moment: the day starts again.
	listed(worldtest.Node{ID: "acme", Hostname: "nodes.acme.com", ConnectCode: "c"})
	assert.Equal(t, "linked ", state())
	listed()
	assert.Equal(t, "linked ", state())
	c.ahead.Store(int64(46 * time.Hour))
	assert.Equal(t, "linked ", state())
	// node-control silent: its old list says nothing, however long that lasts.
	list.Now = func() time.Time { return time.Now().Add(6 * time.Minute) }
	c.ahead.Store(int64(100 * time.Hour))
	assert.Equal(t, "linked ", state())
	list.Now = time.Now
	assert.Equal(t, "linked ", state(), "and the day starts again")
	assert.Equal(t, []string{"acme"}, inKafka())
	c.ahead.Store(int64(125 * time.Hour))
	// While somebody still reads, Kafka keeps the group; the link stops anyway.
	assert.Error(t, g.stop(t.Context(), r.a.store))
	assert.Equal(t, []string{"acme"}, inKafka())
	r.stop()
	assert.Equal(t, "stopped node-gone", state())
	assert.Empty(t, inKafka())
	assert.Equal(t, "stopped node-gone", state(), "and again there is nothing to do")

	// Nobody was connected to it any more: its group goes too.
	gone, err := kgo.NewClient(append(r.kafka, kgo.ConsumerGroup("node-relay.retired"), kgo.ConsumeTopics(topic))...)
	require.NoError(t, err)
	gone.PollFetches(t.Context())
	require.NoError(t, gone.CommitUncommittedOffsets(t.Context()))
	gone.Close()
	other, err := kgo.NewClient(append(r.kafka, kgo.ConsumerGroup("vehicle-triggers"), kgo.ConsumeTopics(topic))...)
	require.NoError(t, err)
	other.PollFetches(t.Context())
	require.NoError(t, other.CommitUncommittedOffsets(t.Context()))
	other.Close()
	state()
	assert.Equal(t, []string{"retired"}, inKafka())
	c.ahead.Store(int64(150 * time.Hour))
	state()
	assert.Empty(t, inKafka())
	all, err := kadm.NewClient(r.prod).ListGroups(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []string{"vehicle-triggers"}, all.Groups(), "nobody else's")
}

// A pod that node-control never answered says so: no delivery starts, and nothing
// else would tell.
func TestNodeListAge(t *testing.T) {
	list := &nodes.List{Now: time.Now}
	age, ok := ages{list: list, since: time.Now().Add(-time.Hour)}.NodeListAge()
	assert.True(t, ok)
	assert.InDelta(t, time.Hour, age, float64(time.Minute))
}

// node-control is down and every pod is new. The relay sends by the list that an
// earlier pod kept, says how old that is, and connects nobody: for that it needs
// the codes.
func TestStartsWithoutNodeControl(t *testing.T) {
	w := worldtest.New(t)
	w.SetNodes(worldtest.Node{ID: "acme", Hostname: "nodes.acme.com", ConnectCode: "s3cret"})
	w.PublishAddress(did("car"), acme)
	var url string
	before := builtWith(t, w, func(s *Settings) { url = s.DatabaseURL })
	require.NoError(t, before.directory.Follow(t.Context()))
	_, _, err := before.store.Connect(t.Context(), links.Link{TokenID: 1, VehicleDID: did("car"), NodeID: "acme", Address: acme, Controller: did("me"), Owner: wallet(1)})
	require.NoError(t, err)
	require.NoError(t, before.manager.Nodes.Refresh(t.Context()))
	db, err := pgx.Connect(t.Context(), url)
	require.NoError(t, err)
	defer func() { _ = db.Close(context.Background()) }()
	_, err = db.Exec(t.Context(), `UPDATE node_list SET at = now() - interval '2 hours'`)
	require.NoError(t, err)

	w.Down("nodecontrol", true)
	a := builtWith(t, w, func(s *Settings) { s.DatabaseURL = url })
	require.ErrorContains(t, a.manager.Nodes.Refresh(t.Context()), "2h0m0s old")
	require.NoError(t, a.set.Reload(t.Context()))
	require.NoError(t, a.set.Fresh())
	_, ok := a.set.Earliest("acme")
	assert.True(t, ok)
	rec := httptest.NewRecorder()
	a.Ops.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	assert.Regexp(t, `(?m)^node_relay_node_list_age_seconds 720\d\.`, rec.Body.String())
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/nodes/acme", nil)
	req.Header.Set(api.CodeHeader, "s3cret")
	a.API.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	// Nothing is stopped by it, however long node-control is away.
	c := &clock{}
	g := &goneNodes{list: a.manager.Nodes, now: c.now, groups: noGroups{}, log: a.log}
	_, err = db.Exec(t.Context(), `UPDATE node_list SET nodes = '[{"id":"spare","hostname":"nodes.spare.com"}]'`)
	require.NoError(t, err)
	require.Error(t, a.manager.Nodes.Refresh(t.Context()))
	for range 3 {
		require.NoError(t, g.stop(t.Context(), a.store))
		c.ahead.Add(int64(25 * time.Hour))
	}
	all, err := a.store.All(t.Context())
	require.NoError(t, err)
	assert.Equal(t, links.Linked, all[0].State)

	// An operator takes it away, while the pod runs.
	_, err = db.Exec(t.Context(), `DELETE FROM node_list`)
	require.NoError(t, err)
	require.Error(t, a.manager.Nodes.Refresh(t.Context()))
	assert.Error(t, a.set.Fresh())
}

type noGroups struct{}

func (noGroups) Nodes(context.Context) ([]string, error) { return nil, nil }
func (noGroups) Delete(context.Context, string) error    { return nil }
