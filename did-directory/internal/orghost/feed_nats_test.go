package orghost

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/orgfeed"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type hostKeys struct{ signer repo.Signer }

func (k hostKeys) Keys(ctx context.Context, org string, _ bool) (repo.KeySchedule, error) {
	key, err := k.signer.PublicKey(ctx, org)
	if err != nil {
		return nil, err
	}
	return repo.SingleKey(key), nil
}

type storeSource struct{ st store.Store }

func (s storeSource) Commits(ctx context.Context, org string, after int64) ([]orgfeed.Entry, error) {
	log, err := s.st.Commits(ctx, org, after, 100)
	out := make([]orgfeed.Entry, len(log))
	for i := range log {
		out[i] = orgfeed.Entry{Committed: log[i]} // a feed reader reads the log whole
	}
	return out, err
}

// The whole path: a write to the host is signed by the org's key, the
// publisher puts it on a real JetStream stream, and a follower takes it off,
// verifies it against the org's key and applies it, in order.
func TestFeedEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opts := &server.Options{Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true, JetStream: true, StoreDir: t.TempDir()}
	ns, err := server.NewServer(opts)
	require.NoError(t, err)
	go ns.Start()
	require.True(t, ns.ReadyForConnections(10*time.Second))
	defer ns.Shutdown()
	nc, err := nats.Connect(ns.ClientURL())
	require.NoError(t, err)
	defer nc.Close()
	js, err := jetstream.New(nc)
	require.NoError(t, err)
	_, err = orgfeed.EnsureStream(ctx, js)
	require.NoError(t, err)

	st := store.NewMemoryStore()
	h := newHost(t, st)
	p := &Publisher{Store: st, Sink: &orgfeed.JetStreamSink{JS: js}, HostID: "dimo-cloud", Sweep: time.Hour, Log: zerolog.Nop()}
	h.repo.OnAppend = p.Notify
	go p.Run(ctx)

	org := h.feedOrg("a")
	var mu sync.Mutex
	var got []repo.Committed
	f := &orgfeed.Follower{Keys: hostKeys{h.repo.Signer}, Source: storeSource{st}, Apply: func(_ context.Context, c *repo.Committed) error {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, *c)
		return nil
	}}
	go func() {
		_ = orgfeed.Consume(ctx, js, f, orgfeed.ConsumeOptions{Orgs: []string{org}, RetryDelay: 50 * time.Millisecond, Log: zerolog.Nop()})
	}()

	h.tag(org, "a")
	h.control("did:dimo:car1", org) // redacted on the stream, fetched whole, applied withheld
	h.tag(org, "b")
	h.tag(org, "c")
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) == 4
	}, 5*time.Second, 10*time.Millisecond)
	log, err := st.Commits(ctx, org, 0, 10)
	require.NoError(t, err)
	require.Len(t, log, 4)
	mu.Lock()
	assert.Equal(t, []repo.Committed{log[0], orgfeed.Withheld(&log[1]), log[2], log[3]}, got)
	mu.Unlock()
	assert.NoError(t, f.Halted(org))
}
