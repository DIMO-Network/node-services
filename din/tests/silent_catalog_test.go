package tests

import (
	"context"
	"net"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/din/internal/lake"
	"github.com/DIMO-Network/node-services/din/internal/natsembed"
	"github.com/DIMO-Network/node-services/din/internal/sink"
	"github.com/DIMO-Network/node-services/din/internal/stream"
	"github.com/DIMO-Network/node-services/internal/pgtest"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// line leads to a Postgres server, and passes nothing on while it is cut: a database
// that is there and doesn't answer.
type line struct {
	mu  sync.RWMutex // held for writing while cut
	url string
}

func newLine(t *testing.T, to string) *line {
	t.Helper()
	u, err := url.Parse(to)
	require.NoError(t, err)
	server := u.Host
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	u.Host = ln.Addr().String()
	l := &line{url: u.String()}
	pass := func(dst, src net.Conn) {
		defer dst.Close() //nolint:errcheck
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			l.mu.RLock()
			_, werr := dst.Write(buf[:n])
			l.mu.RUnlock()
			if err != nil || werr != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s, err := net.Dial("tcp", server)
			if err != nil {
				_ = c.Close()
				continue
			}
			go pass(s, c)
			go pass(c, s)
		}
	}()
	return l
}

// DuckDB takes no notice of a deadline while it waits for Postgres. A commit that
// hangs there isn't a failure that somebody could count, so it must be noticed itself.
func TestSink_NoticesASilentCatalog(t *testing.T) {
	catalog := newLine(t, pgtest.URL(t))
	lk, err := lake.Open(t.Context(), lake.Config{CatalogDSN: catalog.url, DataPath: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = lk.Close() })
	// A host that is gone is noticed by the connections themselves.
	var plain int
	require.NoError(t, lk.DB().QueryRow("SELECT count(*) FROM duckdb_databases() WHERE path LIKE '%postgres://%' AND NOT (path LIKE '%keepalives_idle=%' AND path LIKE '%connect_timeout=%')").Scan(&plain))
	assert.Zero(t, plain, "connections to the catalog without keepalives and a timeout")
	w, err := lk.NewWriter(t.Context(), lake.RawTable)
	require.NoError(t, err)

	srv, err := natsembed.Run(natsembed.Config{StoreDir: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(srv.Shutdown)
	conn, err := natsembed.Connect(srv)
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	js, err := jetstream.New(conn)
	require.NoError(t, err)
	streams, err := stream.EnsureStreams(t.Context(), js, stream.DefaultConfig(), zerolog.Nop())
	require.NoError(t, err)
	cons, err := streams[0].CreateOrUpdateConsumer(t.Context(), jetstream.ConsumerConfig{Durable: "sink", AckPolicy: jetstream.AckExplicitPolicy, AckWait: 5 * time.Second})
	require.NoError(t, err)

	const timeout = time.Second
	stalled := make(chan string, 1)
	s := sink.New(sink.Config{Name: "sink", MaxAge: 50 * time.Millisecond, MinFlushBytes: 1, FlushTimeout: timeout,
		Stalled: func(what string) { stalled <- what }}, cons, w, zerolog.Nop())
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	stored := func() (n int) {
		require.NoError(t, lk.DB().QueryRow("SELECT count(*) FROM lake.raw_events").Scan(&n))
		return n
	}
	events, publisher := roleEvents("a")[:2], stream.NewPublisher(js, 1)
	require.NoError(t, publisher.Publish(ctx, &events[0]))
	require.Eventually(t, func() bool { return stored() == 1 }, 20*time.Second, 50*time.Millisecond)

	catalog.mu.Lock()
	require.NoError(t, publisher.Publish(ctx, &events[1]))
	select {
	case what := <-stalled:
		assert.Equal(t, "commit of sink", what)
	case <-time.After(20 * timeout):
		t.Error("nobody noticed")
	}
	catalog.mu.Unlock()
	// Whether that commit still went through or its message came again.
	require.Eventually(t, func() bool { return stored() >= 2 }, 20*time.Second, 50*time.Millisecond)
	stop()
	require.NoError(t, <-done)
}
