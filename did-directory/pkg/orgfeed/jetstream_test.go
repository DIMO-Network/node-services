package orgfeed

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// runServer starts an embedded nats-server, as the single binary would.
func runServer(t *testing.T, opts *server.Options) *server.Server {
	t.Helper()
	opts.Host, opts.Port, opts.NoLog, opts.NoSigs = "127.0.0.1", -1, true, true
	if opts.JetStream {
		opts.StoreDir = t.TempDir()
	}
	s, err := server.NewServer(opts)
	require.NoError(t, err)
	go s.Start()
	require.True(t, s.ReadyForConnections(10*time.Second))
	t.Cleanup(s.Shutdown)
	return s
}

func dial(t *testing.T, s *server.Server, domain string, opts ...nats.Option) (*nats.Conn, jetstream.JetStream) {
	t.Helper()
	nc, err := nats.Connect(s.ClientURL(), opts...)
	require.NoError(t, err)
	t.Cleanup(nc.Close)
	var js jetstream.JetStream
	if domain != "" {
		js, err = jetstream.NewWithDomain(nc, domain)
	} else {
		js, err = jetstream.New(nc)
	}
	require.NoError(t, err)
	return nc, js
}

func publish(t *testing.T, js jetstream.JetStream, host string, c *repo.Committed) error {
	t.Helper()
	subject, err := Subject(host, c)
	require.NoError(t, err)
	data, err := json.Marshal(FeedEntry(*c))
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return (&JetStreamSink{JS: js}).Publish(ctx, subject, MsgID(c), data)
}

func follow(t *testing.T, js jetstream.JetStream, f *Follower, orgs ...string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	started := make(chan struct{})
	go func() {
		close(started)
		_ = Consume(ctx, js, f, ConsumeOptions{Orgs: orgs, RetryDelay: 50 * time.Millisecond, MaxDeliveries: 3, Log: zerolog.Nop()})
	}()
	<-started
	// Consume creates its consumer before it returns to the loop; wait for it.
	require.Eventually(t, func() bool {
		s, err := js.Stream(context.Background(), Stream)
		if err != nil {
			return false
		}
		info, err := s.Info(context.Background())
		return err == nil && info.State.Consumers > 0
	}, 5*time.Second, 10*time.Millisecond)
}

func (a *applied) got() []int64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]int64(nil), a.seqs...)
}

func streamMsgs(t *testing.T, js jetstream.JetStream) uint64 {
	t.Helper()
	s, err := js.Stream(context.Background(), Stream)
	require.NoError(t, err)
	info, err := s.Info(context.Background())
	require.NoError(t, err)
	return info.State.Msgs
}

// One NATS for everything: the cloud's cluster, or the single binary's
// embedded server. The host publishes, a follower applies, a republish is
// stored once.
func TestFeedOnOneServer(t *testing.T) {
	c, f, a, _, _ := setup(t)
	s := runServer(t, &server.Options{JetStream: true})
	_, js := dial(t, s, "")
	_, err := EnsureStream(context.Background(), js)
	require.NoError(t, err)
	follow(t, js, f, org)

	for _, rk := range []string{"a", "b", "c"} {
		cm := c.add(rk)
		require.NoError(t, publish(t, js, "dimo-cloud", &cm))
	}
	require.NoError(t, publish(t, js, "dimo-cloud", &c.all[1]))
	require.Eventually(t, func() bool { return len(a.got()) == 3 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, []int64{1, 2, 3}, a.got())
	assert.Equal(t, uint64(3), streamMsgs(t, js), "the republished commit is stored once")
}

// A node: its own NATS, with its own JetStream for din, joined to DIMO's hub
// as a leaf node that dials out. The node's org host publishes to the node's
// NATS and the commits land in the hub's stream, once; the node's followers
// read the hub's stream through the hub's JetStream domain.
func TestFeedThroughLeafNode(t *testing.T) {
	c, f, a, _, _ := setup(t)
	leafPort := freePort(t)
	hub := runServer(t, &server.Options{JetStream: true, JetStreamDomain: "hub", LeafNode: server.LeafNodeOpts{Host: "127.0.0.1", Port: leafPort}})
	leafURL, err := url.Parse(fmt.Sprintf("nats://127.0.0.1:%d", leafPort))
	require.NoError(t, err)
	node := runServer(t, &server.Options{JetStream: true, JetStreamDomain: "node",
		LeafNode: server.LeafNodeOpts{Remotes: []*server.RemoteLeafOpts{{URLs: []*url.URL{leafURL}}}}})
	require.Eventually(t, func() bool { return hub.NumLeafNodes() == 1 }, 10*time.Second, 20*time.Millisecond)

	_, hubJS := dial(t, hub, "")
	_, err = EnsureStream(context.Background(), hubJS)
	require.NoError(t, err)

	_, nodeJS := dial(t, node, "")       // the node's own domain, as din uses it
	_, nodeHubJS := dial(t, node, "hub") // the hub's stream, seen from the node
	follow(t, nodeHubJS, f, org)

	for _, rk := range []string{"a", "b"} {
		cm := c.add(rk)
		require.Eventually(t, func() bool { return publish(t, nodeJS, "node-1", &cm) == nil }, 5*time.Second, 50*time.Millisecond)
	}
	require.Eventually(t, func() bool { return len(a.got()) == 2 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, []int64{1, 2}, a.got())
	assert.Equal(t, uint64(2), streamMsgs(t, hubJS))
	_, err = nodeJS.Stream(context.Background(), Stream)
	assert.Error(t, err, "the node keeps no copy of its own: the hub's stream is the feed")
}

// A self-hosted org host: no NATS of its own, one outbound connection to the
// hub, with an account that may publish only under its own host ID and
// receive its acks. It cannot publish as another host or touch the stream's
// configuration, and what it publishes for an org it does not hold the key
// of is refused by every follower, without halting the org.
func TestFeedFromSelfHostedHost(t *testing.T) {
	c, f, a, _, _ := setup(t)
	hub := runServer(t, &server.Options{JetStream: true, Users: []*server.User{
		{Username: "dimo", Password: "dimo"},
		{Username: "acme", Password: "acme", Permissions: &server.Permissions{
			Publish:   &server.SubjectPermission{Allow: []string{"coverage.acme.>"}},
			Subscribe: &server.SubjectPermission{Allow: []string{"_INBOX.>"}},
		}},
	}})
	_, dimoJS := dial(t, hub, "", nats.UserInfo("dimo", "dimo"))
	_, err := EnsureStream(context.Background(), dimoJS)
	require.NoError(t, err)
	follow(t, dimoJS, f, org)

	_, acmeJS := dial(t, hub, "", nats.UserInfo("acme", "acme"), nats.ErrorHandler(func(*nats.Conn, *nats.Subscription, error) {}))
	one := c.add("a")
	require.NoError(t, publish(t, acmeJS, "acme", &one))
	require.Eventually(t, func() bool { return len(a.got()) == 1 }, 5*time.Second, 10*time.Millisecond)

	two := c.add("b")
	assert.Error(t, publish(t, acmeJS, "dimo-cloud", &two), "only under its own host ID")
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = EnsureStream(ctx, acmeJS)
	assert.Error(t, err, "the stream is the hub's to configure")

	thief, _ := newKey(t)
	forger := newChain(t, org, thief)
	forger.head = one
	forged := forger.add("x")
	require.NoError(t, publish(t, acmeJS, "acme", &forged), "the hub stores it; the followers judge it")
	require.Eventually(t, func() bool {
		info, err := dimoJS.Consumer(context.Background(), Stream, consumerName(t, dimoJS))
		return err == nil && info.CachedInfo().AckFloor.Stream >= 2
	}, 5*time.Second, 10*time.Millisecond)
	assert.NoError(t, f.Halted(org))
	assert.Equal(t, []int64{1}, a.got())

	require.NoError(t, publish(t, acmeJS, "acme", &two))
	require.Eventually(t, func() bool { return len(a.got()) == 2 }, 5*time.Second, 10*time.Millisecond)
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func consumerName(t *testing.T, js jetstream.JetStream) string {
	t.Helper()
	s, err := js.Stream(context.Background(), Stream)
	require.NoError(t, err)
	names := s.ConsumerNames(context.Background())
	for n := range names.Name() {
		return n
	}
	t.Fatal("no consumer")
	return ""
}

// hangingSource is an org host that accepts a connection and never answers,
// for one org.
type hangingSource struct {
	Source
	org string
}

func (h *hangingSource) Commits(ctx context.Context, org string, after int64) ([]Entry, error) {
	if org == h.org {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return h.Source.Commits(ctx, org, after)
}

// One org whose host never answers holds up that org's commits only: the
// others keep applying.
func TestSlowHostStallsOnlyItsOrg(t *testing.T) {
	const slow = "did:dimo:bbbbbbbbbbbbbbbbbbbbbbbb"
	c, f, a, src, keys := setup(t)
	slowKey, slowDIDKey := newKey(t)
	keys.schedules[slow] = repo.SingleKey(slowDIDKey)
	s := newChain(t, slow, slowKey)
	f.Source = &hangingSource{Source: src, org: slow}

	srv := runServer(t, &server.Options{JetStream: true})
	_, js := dial(t, srv, "")
	_, err := EnsureStream(context.Background(), js)
	require.NoError(t, err)
	follow(t, js, f)

	s.add("a")
	gapped := s.add("b") // seq 2 arrives first: the follower asks the host for seq 1
	require.NoError(t, publish(t, js, "dimo-cloud", &gapped))
	for _, rk := range []string{"a", "b", "c"} {
		cm := c.add(rk)
		require.NoError(t, publish(t, js, "dimo-cloud", &cm))
	}
	require.Eventually(t, func() bool { return len(a.got()) == 3 }, 5*time.Second, 10*time.Millisecond)
}

// A host that creates the stream and starts before its NATS does not exit: it
// keeps trying until NATS is up.
func TestEnsureStreamWaitsForNATS(t *testing.T) {
	port := freePort(t)
	nc, js, err := Connect(fmt.Sprintf("nats://127.0.0.1:%d", port), "", "", "test")
	require.NoError(t, err, "connecting succeeds while NATS is down, and keeps trying")
	t.Cleanup(nc.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- EnsureStreamRetrying(ctx, js, 50*time.Millisecond, func(error) {}) }()

	time.Sleep(200 * time.Millisecond)
	s, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: port, NoLog: true, NoSigs: true, JetStream: true, StoreDir: t.TempDir()})
	require.NoError(t, err)
	go s.Start()
	t.Cleanup(s.Shutdown)
	require.NoError(t, <-done)
	_, err = js.Stream(ctx, Stream)
	require.NoError(t, err)
}

// A message that cannot apply yet waits longer each time, up to
// MaxRetryDelay, and is given up on after MaxDeliveries.
func TestRetryDelays(t *testing.T) {
	var o ConsumeOptions
	assert.Equal(t, 5*time.Second, o.delay(1))
	assert.Equal(t, 10*time.Second, o.delay(2))
	assert.Equal(t, 640*time.Second, o.delay(8))
	assert.Equal(t, MaxRetryDelay, o.delay(9))
	assert.Equal(t, MaxRetryDelay, o.delay(20))
	assert.Equal(t, 20, o.maxDeliveries())
	var total time.Duration
	for n := 1; n < o.maxDeliveries(); n++ {
		total += o.delay(n)
	}
	assert.InDelta(t, 3*time.Hour, total, float64(30*time.Minute), "about three hours before a message is given up on")
}
