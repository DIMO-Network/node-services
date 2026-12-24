package nodes

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/defaultmodule"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
	"github.com/DIMO-Network/node-services/did-directory/pkg/relaycert"
	"github.com/DIMO-Network/node-services/internal/publicdial"
	"github.com/DIMO-Network/node-services/relay/internal/deliver"
	"github.com/DIMO-Network/node-services/relay/internal/metrics"
)

const (
	relayDID = "did:dimo:abcdefghijklmnopqrstuvwx"
	contract = "0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF"
	topic    = "topic.device.signals"
)

// fakeNode is a whole node on one TLS server: service directory, dauth, CAE and
// din, reached by their real names through client.
type fakeNode struct {
	wires sync.Map // *wire, the connections to it
	host  string
	srv   *httptest.Server
	id    atomic.Pointer[pki]
	// others has the certificate of a service whose is not id: by its name before
	// the host, a pki. It is what the service has, and unlisted that the directory
	// doesn't publish it.
	others   sync.Map
	unlisted atomic.Bool
	hellos   sync.Map    // by service: *atomic.Int32, connections begun
	refuse   atomic.Bool // dauth: relay_not_allowed
	enrols   atomic.Int32
	mu       sync.Mutex
	got      []string
	hits     atomic.Int32
	din      atomic.Value // the name din is published under
	cae      atomic.Value // and its CA
	dins     map[string]int
}

// pki is a node's root, which here is its server's certificate too.
type pki struct {
	ca   *x509.Certificate
	key  *ecdsa.PrivateKey
	root string
	pool *x509.CertPool
}

// newRoot gives the node a new root, as when its CA is made anew.
func (n *fakeNode) newRoot(t *testing.T) { t.Helper(); n.id.Store(newPKI(t, n.host)) }

// of is what service has.
func (n *fakeNode) of(service string) *pki {
	if id, ok := n.others.Load(service); ok {
		return id.(*pki)
	}
	return n.id.Load()
}

// lists is what the directory says that service has.
func (n *fakeNode) lists(service string) string {
	if n.unlisted.Load() {
		return n.id.Load().root
	}
	return n.of(service).root
}

func newPKI(t *testing.T, host string) *pki {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, DNSNames: []string{"*." + host},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	id := &pki{ca: ca, key: key, root: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), pool: x509.NewCertPool()}
	id.pool.AddCert(ca)
	return id
}

func newFakeNode(t *testing.T, host string) *fakeNode {
	t.Helper()
	n := &fakeNode{host: host, dins: map[string]int{}}
	n.din.Store("din")
	n.cae.Store("cae")
	n.newRoot(t)

	mux := http.NewServeMux()
	mux.HandleFunc("GET storage-node."+host+"/.well-known/index.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"services": []map[string]string{
			{"name": "Din", "url": "https://" + n.din.Load().(string) + "." + host, "rootCertificate": n.lists("din")},
			{"name": "Auth", "url": "https://dauth." + host + "/signin"},
			{"name": "CAE", "url": "https://" + n.cae.Load().(string) + "." + host, "rootCertificate": n.lists("cae")},
		}})
	})
	mux.HandleFunc("POST dauth."+host+"/signin/challenge", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			DID, Scope, JKT string
			Audience        []string
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if n.refuse.Load() {
			http.Error(w, `{"error":"relay_not_allowed"}`, http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "n1", "challenge": fmt.Sprintf(
			"dauth wants you to sign in as\n%s\n\nFor: %s\nScope: %s\nKey: %s\n\nNonce: n1", req.DID, strings.Join(req.Audience, ", "), req.Scope, req.JKT)})
	})
	mux.HandleFunc("POST dauth."+host+"/signin/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok", "expires_in": 600})
	})
	sign := func(w http.ResponseWriter, r *http.Request) {
		n.enrols.Add(1)
		var req struct{ CSR string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		b, _ := pem.Decode([]byte(req.CSR))
		csr, err := x509.ParseCertificateRequest(b.Bytes)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		id := n.id.Load()
		leaf, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(2), URIs: csr.URIs, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(168 * time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, id.ca, csr.PublicKey, id.key)
		_ = json.NewEncoder(w).Encode(map[string]any{"certChain": []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf}))}})
	}
	mux.HandleFunc("POST cae."+host+"/1.0/sign", sign)
	mux.HandleFunc("POST cae2."+host+"/1.0/sign", sign)
	takes := func(w http.ResponseWriter, r *http.Request) {
		if len(r.TLS.PeerCertificates) == 0 || r.TLS.PeerCertificates[0].URIs[0].String() != relayDID {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		var events []struct{ Subject string }
		_ = json.NewDecoder(r.Body).Decode(&events)
		n.mu.Lock()
		defer n.mu.Unlock()
		n.dins[strings.TrimSuffix(r.Host, "."+host)]++
		for _, e := range events {
			n.got = append(n.got, e.Subject)
		}
	}
	mux.HandleFunc("POST din."+host+"/", takes)
	mux.HandleFunc("POST din2."+host+"/", takes)
	n.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { n.hits.Add(1); mux.ServeHTTP(w, r) }))
	n.srv.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		service, _, _ := strings.Cut(hello.ServerName, ".")
		begun, _ := n.hellos.LoadOrStore(service, &atomic.Int32{})
		begun.(*atomic.Int32).Add(1)
		id := n.of(service)
		return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{id.ca.Raw}, PrivateKey: id.key}}, ClientAuth: tls.VerifyClientCertIfGiven, ClientCAs: n.id.Load().pool,
			NextProtos: []string{"h2", "http/1.1"}}, nil
	}}
	n.srv.EnableHTTP2 = true // as din
	n.srv.Config.ErrorLog = slog.NewLogLogger(slog.DiscardHandler, 0)
	n.srv.StartTLS()
	t.Cleanup(n.srv.Close)
	return n
}

func (n *fakeNode) taken() []string { n.mu.Lock(); defer n.mu.Unlock(); return slices.Clone(n.got) }

// client reaches the node by its names, as production's reaches a real one.
func (n *fakeNode) client(timeout time.Duration) *http.Client {
	c := publicdial.Client(timeout)
	tr := c.Transport.(*http.Transport)
	tr.TLSClientConfig = &tls.Config{RootCAs: n.id.Load().pool}
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		c, err := new(net.Dialer).DialContext(ctx, network, n.srv.Listener.Addr().String())
		if err != nil {
			return nil, err
		}
		wire := &wire{Conn: c, closed: make(chan struct{})}
		n.wires.Store(wire, true)
		return wire, nil
	}
	return c
}

// wire is a connection that can die as one does when the machine behind it goes:
// what is sent is accepted, and nothing comes back.
type wire struct {
	net.Conn
	dead   atomic.Bool
	closed chan struct{}
	once   sync.Once
}

func (w *wire) Read(b []byte) (int, error) {
	n, err := w.Conn.Read(b)
	if w.dead.Load() {
		<-w.closed
		return 0, net.ErrClosed
	}
	return n, err
}

func (w *wire) Write(b []byte) (int, error) {
	if w.dead.Load() {
		return len(b), nil
	}
	return w.Conn.Write(b)
}

func (w *wire) Close() error {
	w.once.Do(func() { close(w.closed) })
	return w.Conn.Close()
}

type routes struct {
	mu sync.Mutex
	m  map[string]time.Time // node: since, for token 1
}

func (r *routes) set(node string, on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]time.Time{}
	}
	if on {
		r.m[node] = time.Now().Add(-time.Hour)
	} else {
		delete(r.m, node)
	}
}
func (r *routes) ByToken(node string, tok uint64) (deliver.Route, bool) {
	since, ok := r.Earliest(node)
	return deliver.Route{VehicleDID: fmt.Sprintf("did:dimo:car%d", tok), Since: since}, ok && tok == 1
}
func (r *routes) Earliest(node string) (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.m[node]
	return t, ok
}
func (r *routes) Wait(ctx context.Context) error { return ctx.Err() }

func quiet() *slog.Logger    { return slog.New(slog.NewTextHandler(io.Discard, nil)) }
func fast(int) time.Duration { return 20 * time.Millisecond }

type rig struct {
	*Manager
	routes *routes
	list   *atomic.Value // []Info, or nil for a 500
	prod   *kgo.Client
	nodes  map[string]*fakeNode
	tick   func() // one pass of Run's two loops

	recheck, suspect, ping time.Duration
}

func newRig(t *testing.T, nodes ...*fakeNode) *rig {
	t.Helper()
	c, err := kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(1, topic))
	require.NoError(t, err)
	t.Cleanup(c.Close)
	p, err := kgo.NewClient(kgo.SeedBrokers(c.ListenAddrs()...))
	require.NoError(t, err)
	t.Cleanup(p.Close)
	r := &rig{recheck: 50 * time.Millisecond, suspect: time.Hour, routes: &routes{}, list: &atomic.Value{}, prod: p, nodes: map[string]*fakeNode{}}
	r.list.Store([]Info{})
	for _, n := range nodes {
		r.nodes[n.host] = n
	}
	nc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		l := r.list.Load().([]Info)
		if l == nil {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(l)
	}))
	t.Cleanup(nc.Close)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	defs, _, err := defaultmodule.LoadSignalAndEventNameMap()
	require.NoError(t, err)
	r.Manager = &Manager{
		Nodes: &List{URL: nc.URL, HTTP: nc.Client(), Now: time.Now}, Routes: r.routes,
		Kafka: []kgo.Opt{kgo.SeedBrokers(c.ListenAddrs()...), kgo.FetchMaxWait(50 * time.Millisecond)}, Topics: []string{topic},
		Worker: func(node string) *deliver.Worker {
			return &deliver.Worker{
				NodeID: node, RelayDID: relayDID, ChainID: 137, Contract: contract, Defs: defs, Routes: r.routes,
				Signer:    provenance.Signer{Key: key, KID: relayDID + "#signing"},
				Delivered: func(string) {}, Refused: func(string) {}, Backoff: fast, Limits: deliver.DefaultLimits,
				GrantHold: time.Minute, GiveUp: 72 * time.Hour, Now: time.Now, Log: quiet(),
			}
		},
		Conn: func(i Info) *Conn {
			c := NewConn(i.Hostname, relaycert.Identity{DID: relayDID, Key: key}, quiet())
			c.HTTP, c.Backoff, c.Recheck, c.Suspect = r.nodes[i.Hostname].client, fast, r.recheck, r.suspect
			if r.ping > 0 {
				c.Ping = r.ping
			}
			return c
		},
		Metrics: &metrics.Collector{}, Log: quiet(), Restart: fast,
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); r.stopAll() })
	r.tick = func() {
		_ = r.Nodes.Refresh(ctx)
		r.Match(ctx)
	}
	return r
}

func (r *rig) produce(t *testing.T) {
	t.Helper()
	key := "did:erc721:137:" + contract + ":1"
	h := cloudevent.CloudEventHeader{SpecVersion: "1.0", ID: rand.Text(), Source: "s", Producer: "p", Subject: key, Time: time.Now(), Type: cloudevent.TypeSignals}
	v, err := json.Marshal(vss.PackSignals(h, []vss.Signal{{Data: vss.SignalData{Timestamp: h.Time, Name: "speed", ValueNumber: 1}}}))
	require.NoError(t, err)
	require.NoError(t, r.prod.ProduceSync(t.Context(), &kgo.Record{Topic: topic, Key: []byte(key), Value: v}).FirstErr())
}

func (r *rig) settles(t *testing.T, want ...string) {
	t.Helper()
	require.Eventually(t, func() bool {
		r.tick()
		got := r.Running()
		slices.Sort(got)
		return slices.Equal(got, want)
	}, 10*time.Second, 10*time.Millisecond, "running: want %v", want)
}

func delivers(t *testing.T, n *fakeNode, count int) {
	t.Helper()
	require.Eventually(t, func() bool { return len(n.taken()) == count }, 10*time.Second, 10*time.Millisecond, "%s: %v", n.host, count)
}

// commits waits until node's group has finished count records: a delivery that is
// stopped before that sends them again, which these tests don't mean.
func (r *rig) commits(t *testing.T, node string, count int64) {
	t.Helper()
	require.Eventually(t, func() bool {
		offs, err := kadm.NewClient(r.prod).FetchOffsets(t.Context(), "node-relay."+node)
		o, ok := offs.Lookup(topic, 0)
		return err == nil && ok && o.At == count
	}, 10*time.Second, 10*time.Millisecond)
}

func TestManager_NodesComeAndGo(t *testing.T) {
	a, b := newFakeNode(t, "a.example"), newFakeNode(t, "b.example")
	r := newRig(t, a, b)
	ia, ib := Info{"a", "a.example", "c1"}, Info{"b", "b.example", "c2"}

	r.list.Store([]Info{ia, ib})
	r.settles(t)
	assert.Zero(t, a.hits.Load(), "a node nobody uses hears nothing")

	r.routes.set("a", true)
	r.settles(t, "a")
	r.produce(t)
	delivers(t, a, 1)
	assert.Zero(t, b.hits.Load())
	conn := r.running["a"]

	// A new connect code is the owner's matter: nothing restarts.
	ia.ConnectCode = "c9"
	r.list.Store([]Info{ia, ib})
	r.settles(t, "a")
	assert.Same(t, conn, r.running["a"])
	n, _ := r.Nodes.Get("a")
	assert.Equal(t, "c9", n.ConnectCode)

	// node-control down for an hour changes nothing.
	r.list.Store([]Info(nil))
	for range 120 {
		r.tick()
	}
	assert.Same(t, conn, r.running["a"])
	r.produce(t)
	delivers(t, a, 2)
	r.commits(t, "a", 2)

	// Off the list, the node gets nothing more; back on it, its backlog.
	r.list.Store([]Info{ib})
	r.settles(t)
	r.produce(t)
	time.Sleep(100 * time.Millisecond)
	assert.Len(t, a.taken(), 2)
	r.list.Store([]Info{ia, ib})
	r.settles(t, "a")
	delivers(t, a, 3)

	r.routes.set("a", false)
	r.settles(t)
}

// A node's new root is noticed in time, whether din could still be reached
// (Recheck) or not (Suspect).
func TestManager_NewRoot(t *testing.T) {
	all := func(n *fakeNode) { n.newRoot(t) }
	for name, c := range map[string]struct {
		set  func(r *rig)
		root func(n *fakeNode)
	}{
		"by the clock":                 {func(*rig) {}, all},
		"because din can't be reached": {func(r *rig) { r.recheck, r.suspect = time.Hour, 20*time.Millisecond }, all},
		"din's alone":                  {func(*rig) {}, func(n *fakeNode) { n.others.Store("din", newPKI(t, n.host)) }},
	} {
		t.Run(name, func(t *testing.T) {
			a := newFakeNode(t, "a.example")
			r := newRig(t, a)
			c.set(r)
			r.list.Store([]Info{{"a", "a.example", "c"}})
			r.routes.set("a", true)
			r.settles(t, "a")
			r.produce(t)
			delivers(t, a, 1)
			r.commits(t, "a", 1)
			c.root(a)
			a.srv.CloseClientConnections()
			r.produce(t)
			delivers(t, a, 2)
		})
	}
}

// din moved to another address while the old one still answers.
func TestManager_NewAddress(t *testing.T) {
	a := newFakeNode(t, "a.example")
	r := newRig(t, a)
	r.list.Store([]Info{{"a", "a.example", "c"}})
	r.routes.set("a", true)
	r.settles(t, "a")
	r.produce(t)
	delivers(t, a, 1)
	a.din.Store("din2")
	require.Eventually(t, func() bool {
		r.produce(t)
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.dins["din2"] > 0
	}, 10*time.Second, 20*time.Millisecond)
}

// The node's CA moved to another address. The next certificate comes from there, and
// not only after the relay's next start.
func TestManager_NewCAAddress(t *testing.T) {
	a := newFakeNode(t, "a.example")
	r := newRig(t, a)
	r.list.Store([]Info{{"a", "a.example", "c"}})
	r.routes.set("a", true)
	r.settles(t, "a")
	require.Eventually(t, func() bool { return a.enrols.Load() == 1 }, 10*time.Second, 10*time.Millisecond)
	a.cae.Store("cae2")
	require.Eventually(t, func() bool { _, asked := a.hellos.Load("cae2"); return asked && a.enrols.Load() == 2 }, 10*time.Second, 10*time.Millisecond)
	r.produce(t)
	delivers(t, a, 1)
}

// The same node under a new hostname is another place: everything starts again
// there, and the old one hears nothing more.
func TestManager_NewHostname(t *testing.T) {
	a, moved := newFakeNode(t, "a.example"), newFakeNode(t, "moved.example")
	r := newRig(t, a, moved)
	r.list.Store([]Info{{"a", "a.example", "c"}})
	r.routes.set("a", true)
	r.settles(t, "a")
	r.produce(t)
	delivers(t, a, 1)
	r.commits(t, "a", 1)
	r.list.Store([]Info{{"a", "moved.example", "c"}})
	require.Eventually(t, func() bool { r.tick(); return moved.enrols.Load() > 0 }, 10*time.Second, 10*time.Millisecond)
	r.produce(t)
	delivers(t, moved, 1)
	assert.Len(t, a.taken(), 1)
}

// The node left the list between the manager's look and the start of its delivery.
// A new group doesn't begin at a guess then: it would be past what waits.
func TestManager_NoRouteJustNow(t *testing.T) {
	a := newFakeNode(t, "a.example")
	r := newRig(t, a)
	info := Info{"a", "a.example", "c"}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	assert.ErrorIs(t, r.work(ctx, info, r.Conn(info)), errNoRoute)
}

// Somebody answers in a node's name with another certificate than its directory
// publishes. At its din they get no event, and at its CA no token.
func TestManager_AnotherCertificate(t *testing.T) {
	for service, got := range map[string]func(n *fakeNode) int{
		"din": func(n *fakeNode) int { return len(n.taken()) },
		"cae": func(n *fakeNode) int { return int(n.enrols.Load()) },
	} {
		t.Run(service, func(t *testing.T) {
			a := newFakeNode(t, "a.example")
			r := newRig(t, a)
			a.unlisted.Store(true)
			a.others.Store(service, newPKI(t, a.host))
			r.list.Store([]Info{{"a", "a.example", "c"}})
			r.routes.set("a", true)
			r.settles(t, "a")
			r.produce(t)
			require.Eventually(t, func() bool {
				begun, ok := a.hellos.Load(service)
				return ok && begun.(*atomic.Int32).Load() > 2
			}, 10*time.Second, 10*time.Millisecond, "it is tried")
			assert.Zero(t, got(a))

			a.others.Delete(service) // it was that alone
			require.Eventually(t, func() bool { return len(a.taken()) == 1 }, 10*time.Second, 10*time.Millisecond)
		})
	}
}

// The machine behind the relay's connection to a node goes away without a word. The
// next events go over a new one, and not over that until the system gives it up.
func TestManager_DeadConnection(t *testing.T) {
	a := newFakeNode(t, "a.example")
	r := newRig(t, a)
	r.recheck, r.ping = time.Hour, 200*time.Millisecond
	r.list.Store([]Info{{"a", "a.example", "c"}})
	r.routes.set("a", true)
	r.settles(t, "a")
	r.produce(t)
	delivers(t, a, 1)
	r.commits(t, "a", 1)
	a.wires.Range(func(w, _ any) bool { w.(*wire).dead.Store(true); return true })
	r.produce(t)
	delivers(t, a, 2)
}

// One node that hangs on every connection must not hold up another, the
// manager's own pass, or the shutdown.
func TestManager_HungNode(t *testing.T) {
	a, hung := newFakeNode(t, "a.example"), &fakeNode{host: "hung.example"}
	hung.newRoot(t)
	l, err := net.Listen("tcp", "127.0.0.1:0") // accepts and never speaks TLS
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	hung.srv = &httptest.Server{Listener: l}
	r := newRig(t, a, hung)
	r.list.Store([]Info{{"a", "a.example", "c"}, {"hung", "hung.example", "c"}})
	r.routes.set("a", true)
	r.routes.set("hung", true)
	start := time.Now()
	r.tick()
	assert.Less(t, time.Since(start), 2*time.Second)
	r.produce(t)
	delivers(t, a, 1)
	start = time.Now()
	r.stopAll()
	assert.Less(t, time.Since(start), 3*time.Second)
}

func TestConn_NotAcceptedIsTheRelaysRefusal(t *testing.T) {
	a := newFakeNode(t, "a.example")
	a.refuse.Store(true)
	r := newRig(t, a)
	r.list.Store([]Info{{"a", "a.example", "c"}})
	r.routes.set("a", true)
	r.settles(t, "a")
	r.produce(t)
	conn := r.Conn(Info{"a", "a.example", "c"})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go conn.Run(ctx)
	var u *deliver.Unavailable
	require.Eventually(t, func() bool { _, err := conn.Din(); return assert.ErrorAs(t, err, &u) && u.Relay }, 5*time.Second, 10*time.Millisecond)
	a.refuse.Store(false)
	delivers(t, a, 1)
	require.Eventually(t, func() bool { return !conn.CertificateNotAfter().IsZero() }, 5*time.Second, 10*time.Millisecond)
}

// Production's client: a node whose names resolve into DIMO's cluster is never
// dialed.
func TestDial_RefusesPrivate(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c := NewConn("a.example", relaycert.Identity{}, quiet())
	for _, u := range []string{srv.URL, "http://169.254.169.254/latest/meta-data/", "http://[::1]:1/", "http://[::ffff:10.0.0.1]/", "http://[64:ff9b::a00:1]/"} {
		//nolint:bodyclose // no response
		_, err := c.HTTP(time.Second).Get(u)
		assert.ErrorIs(t, err, publicdial.ErrNotPublic, u)
	}
	assert.Zero(t, hits.Load())
}

// Every pod is replaced while node-control is down, as after an outage of the
// region. The vehicles' data goes on.
func TestManager_StartsWithoutNodeControl(t *testing.T) {
	a := newFakeNode(t, "a.example")
	r := newRig(t, a)
	r.Nodes.Kept = &kept{now: time.Now}
	r.list.Store([]Info{{"a", "a.example", "c"}})
	r.routes.set("a", true)
	r.settles(t, "a")
	r.produce(t)
	delivers(t, a, 1)
	r.commits(t, "a", 1)

	r.stopAll()
	r.list.Store([]Info(nil))
	r.running = nil
	r.Nodes = &List{URL: r.Nodes.URL, HTTP: r.Nodes.HTTP, Now: time.Now, Kept: r.Nodes.Kept}
	r.produce(t)
	r.settles(t, "a")
	delivers(t, a, 2)
}
