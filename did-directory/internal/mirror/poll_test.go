package mirror_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/mirror"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// How the mirror polls: what a slow, silent or absent upstream costs its readers.

// poller is an upstream a function call away, for a mirror that runs by itself in a
// synctest bubble.
type poller struct {
	*mirrored
	mu    sync.Mutex
	polls []time.Duration // when each poll came, from the start
	start time.Time
	// answer replaces the feed's, by the number of the poll from 0.
	answer func(n int, r *http.Request) (*http.Response, error)
	feed   *feed
}

func newPoller(t *testing.T, opts mirror.Options, answer func(n int, r *http.Request) (*http.Response, error)) *poller {
	t.Helper()
	log := storetest.New(t).Log(t, hourAgo())
	p := &poller{start: time.Now(), answer: answer, feed: &feed{text: map[int64]string{}}}
	p.feed.serve(log.Lines)
	opts.Upstream, opts.Client, opts.Now = "http://registry.example", &http.Client{Transport: p}, time.Now
	if opts.PollInterval == 0 {
		opts.PollInterval = time.Second
	}
	if opts.MaxLag == 0 {
		opts.MaxLag = 5 * time.Second
	}
	p.mirrored = newMirrorWith(t, nil, opts, zerolog.Nop())
	return p
}

func (p *poller) RoundTrip(r *http.Request) (*http.Response, error) {
	p.mu.Lock()
	n := len(p.polls)
	p.polls = append(p.polls, time.Since(p.start))
	p.mu.Unlock()
	if p.answer != nil {
		if resp, err := p.answer(n, r); resp != nil || err != nil {
			return resp, err
		}
	}
	w := httptest.NewRecorder()
	p.feed.ServeHTTP(w, r)
	return w.Result(), nil
}

// run runs the mirror for d, and returns when it polled.
func (p *poller) run(d time.Duration) []time.Duration {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	p.m.Run(ctx)
	return p.polls
}

// body is an answer's body that sends its parts one after another, and waits after
// each. Then it ends, or stays silent for good.
type body struct {
	ctx   context.Context
	parts []string
	wait  time.Duration
	ends  bool
}

func (b *body) Read(p []byte) (int, error) {
	switch {
	case b.ctx.Err() != nil:
		return 0, b.ctx.Err()
	case len(b.parts) == 0 && b.ends:
		return 0, io.EOF
	case len(b.parts) == 0:
		<-b.ctx.Done()
		return 0, b.ctx.Err()
	}
	n := copy(p, b.parts[0])
	if b.parts[0] = b.parts[0][n:]; b.parts[0] == "" {
		b.parts = b.parts[1:]
	}
	select {
	case <-time.After(b.wait):
		return n, nil
	case <-b.ctx.Done():
		return 0, b.ctx.Err()
	}
}

func (b *body) Close() error { return nil }

func exportAnswer(r *http.Request, head string, wait time.Duration, parts ...string) *http.Response {
	return &http.Response{StatusCode: 200, Request: r, ProtoMajor: 1, ProtoMinor: 1, ContentLength: -1,
		Header: http.Header{"Content-Type": {"application/jsonl"}, mirror.SeqHeader: {head}},
		Body:   &body{ctx: r.Context(), parts: parts, wait: wait}}
}

// A connection that dies in silence costs one poll, and no reader notices: the
// next one comes in time. MIRROR_MAX_LAG and the poll interval are the defaults.
func TestLostPollLeavesTheMirrorFresh(t *testing.T) {
	for name, lost := range map[string]func(r *http.Request) (*http.Response, error){
		"no answer": func(r *http.Request) (*http.Response, error) {
			<-r.Context().Done()
			return nil, r.Context().Err()
		},
		"stalled after the headers": func(r *http.Request) (*http.Response, error) { return exportAnswer(r, "1", 0), nil },
		"stalled in the body": func(r *http.Request) (*http.Response, error) {
			return exportAnswer(r, "2", time.Second, `{"seq":2,`), nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newPoller(t, mirror.Options{}, func(n int, r *http.Request) (*http.Response, error) {
					if n == 2 {
						return lost(r)
					}
					return nil, nil
				})
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() { p.m.Run(ctx); close(done) }()
				synctest.Wait()
				for range 200 {
					p.mu.Lock()
					polls := slices.Clone(p.polls)
					p.mu.Unlock()
					require.False(t, p.m.Stale(), "stale after %s, polls at %s", time.Since(p.start), polls)
					time.Sleep(100 * time.Millisecond)
					synctest.Wait()
				}
				cancel()
				<-done
				assert.Greater(t, len(p.polls), 10)
			})
		})
	}
}

// An answer that keeps coming is no lost one, however long it takes to arrive, up
// to ten seconds. Nor is one whose records take long to store.
func TestSlowPollIsNotDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var parts []string
		for range 8 {
			parts = append(parts, "\n")
		}
		slow := func(n int, r *http.Request) (*http.Response, error) {
			resp := exportAnswer(r, "1", time.Second, parts...)
			resp.Body.(*body).ends = true
			return resp, nil
		}
		p := newPoller(t, mirror.Options{MaxLag: 4 * time.Second}, slow)
		_, err := p.m.SyncPage(context.Background())
		require.ErrorContains(t, err, "nothing after seq 0", "it was read to its end")
		assert.Equal(t, 8*time.Second, time.Since(p.start))

		endless := func(n int, r *http.Request) (*http.Response, error) {
			return exportAnswer(r, "1", time.Second, strings.Split(strings.Repeat("\n", 60), "")...), nil
		}
		p = newPoller(t, mirror.Options{MaxLag: 4 * time.Second}, endless)
		_, err = p.m.SyncPage(context.Background())
		require.Error(t, err)
		assert.Equal(t, 10*time.Second, time.Since(p.start), "the limit for all of it")

		// The store takes three seconds for each record.
		h := newHonest(t)
		st := &slowStore{Store: mirrorStore(t)}
		p = newPoller(t, mirror.Options{MaxLag: 4 * time.Second}, func(_ int, r *http.Request) (*http.Response, error) {
			var lines []string
			for _, l := range h.Lines[:3] {
				text, err := json.Marshal(l)
				assert.NoError(t, err)
				lines = append(lines, string(text)+"\n")
			}
			resp := exportAnswer(r, "3", 0, lines...)
			resp.Body.(*body).ends = true
			return resp, nil
		})
		p.mirrored = newMirrorWith(t, st, mirror.Options{MaxLag: 4 * time.Second, Upstream: "http://registry.example",
			Client: &http.Client{Transport: p}, Now: time.Now}, zerolog.Nop())
		caughtUp, err := p.m.SyncPage(context.Background())
		require.NoError(t, err)
		assert.True(t, caughtUp)
	})
}

type slowStore struct{ store.Store }

func (s *slowStore) Registry(ctx context.Context) (*did.RegistryState, error) {
	time.Sleep(3 * time.Second)
	return s.Store.Registry(ctx)
}

// The same over a real connection: the server gets rid of the request too.
func TestStalledPollIsDroppedOnTheWire(t *testing.T) {
	for name, send := range map[string]bool{"no answer": false, "half an answer": true} {
		t.Run(name, func(t *testing.T) {
			gone := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if send {
					w.Header().Set("Content-Type", "application/jsonl")
					w.Header().Set(mirror.SeqHeader, "1")
					_, _ = io.WriteString(w, `{"seq":`)
					w.(http.Flusher).Flush()
				}
				<-r.Context().Done()
				close(gone)
			}))
			t.Cleanup(srv.Close)
			mi := newMirrorWith(t, nil, mirror.Options{Upstream: srv.URL, MaxLag: 300 * time.Millisecond}, zerolog.Nop())
			start := time.Now()
			_, err := mi.m.SyncPage(context.Background())
			require.ErrorContains(t, err, "nothing came for 100ms")
			assert.Less(t, time.Since(start), 3*time.Second)
			assert.Nil(t, mi.m.Halted())
			<-gone
		})
	}
}

// deadWires is a TCP proxy whose connections can all go dead without a word, as
// they do when a NAT or a load balancer forgets them. New ones work.
type deadWires struct {
	net.Listener
	to    string
	mu    sync.Mutex
	wires []*wire
}

type wire struct {
	from, to net.Conn
	dead     atomic.Bool
}

func (w *wire) copy(to, from net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := from.Read(buf)
		switch dead := w.dead.Load(); {
		case err != nil:
			if !dead {
				_ = to.Close()
			}
			return
		case !dead:
			_, _ = to.Write(buf[:n])
		}
	}
}

func newDeadWires(t *testing.T, to string) *deadWires {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	d := &deadWires{Listener: l, to: to}
	t.Cleanup(func() {
		_ = l.Close()
		d.mu.Lock()
		defer d.mu.Unlock()
		for _, w := range d.wires {
			_ = w.from.Close()
			_ = w.to.Close()
		}
	})
	go func() {
		for {
			from, err := l.Accept()
			if err != nil {
				return
			}
			to, err := net.Dial("tcp", d.to)
			if err != nil {
				_ = from.Close()
				return
			}
			w := &wire{from: from, to: to}
			d.mu.Lock()
			d.wires = append(d.wires, w)
			d.mu.Unlock()
			go w.copy(to, from)
			go w.copy(from, to)
		}
	}()
	return d
}

// cut makes every connection there is go dead, and returns how many.
func (d *deadWires) cut() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, w := range d.wires {
		if !w.dead.Swap(true) {
			n++
		}
	}
	return n
}

// When one connection goes dead the others may have as well, and a request that is
// under way on one keeps it from being idle. The poll after the lost one uses none
// of them.
func TestDeadConnectionsCostOnePoll(t *testing.T) {
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) {
			f := &feed{text: map[int64]string{}}
			f.serve(storetest.New(t).Log(t, hourAgo()).Lines)
			srv := httptest.NewUnstartedServer(f)
			srv.EnableHTTP2 = proto == "HTTP/2.0"
			srv.StartTLS()
			t.Cleanup(srv.Close)
			wires := newDeadWires(t, srv.Listener.Addr().String())

			// The mirror's own client, but for whose certificate it trusts.
			original := http.DefaultTransport
			trusting := original.(*http.Transport).Clone()
			trusting.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			http.DefaultTransport = trusting
			t.Cleanup(func() { http.DefaultTransport = original })
			mi := newMirrorWith(t, nil, mirror.Options{Upstream: "https://" + wires.Addr().String(), MaxLag: 600 * time.Millisecond, Now: time.Now}, zerolog.Nop())

			// Two requests at once leave two connections of HTTP/1.1 behind.
			mi.sync()
			var both sync.WaitGroup
			both.Add(2)
			f.answers(func(w http.ResponseWriter, r *http.Request) bool {
				assert.Equal(t, proto, r.Proto)
				if strings.HasSuffix(r.URL.Path, "/log/audit") {
					both.Done()
					both.Wait()
				}
				return false
			})
			read := func(didStr string) {
				adaptor.FiberApp(mi.app)(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/"+didStr, nil))
			}
			var reads sync.WaitGroup
			for _, last := range []string{"a", "b"} {
				reads.Go(func() { read("did:dimo:bbbbbbbbbbbbbbbbbbbbbbb" + last) })
			}
			reads.Wait()
			f.answers(nil)

			assert.Equal(t, map[string]int{"HTTP/1.1": 2, "HTTP/2.0": 1}[proto], wires.cut())
			go read(nobody)
			_, err := mi.m.SyncPage(context.Background())
			require.ErrorContains(t, err, "nothing came for 200ms")
			mi.sync()
			// The read that is still under way may have opened one more.
			assert.Positive(t, wires.cut())
		})
	}
}

// While the upstream is away the mirror refuses its readers. So once it is back
// nobody waits more than two seconds for the next poll, or for the poll interval if
// that is longer.
func TestBackoffIsShort(t *testing.T) {
	for interval, most := range map[time.Duration]time.Duration{
		100 * time.Millisecond: 2 * time.Second, time.Second: 2 * time.Second, 3 * time.Second: 3 * time.Second,
	} {
		t.Run(interval.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newPoller(t, mirror.Options{PollInterval: interval, MaxLag: 5 * time.Second}, func(int, *http.Request) (*http.Response, error) {
					return nil, io.ErrUnexpectedEOF
				})
				polls := p.run(time.Minute)
				gaps := make([]time.Duration, 0, len(polls))
				for i := range polls[1:] {
					gaps = append(gaps, polls[i+1]-polls[i])
				}
				assert.Equal(t, interval, gaps[0])
				assert.Equal(t, most, slices.Max(gaps))
				assert.Equal(t, most, gaps[len(gaps)-1])
			})
		})
	}
}

// An upstream that names a head and sends nothing up to it is asked again later,
// not as fast as it answers.
func TestEmptyPageBelowTheHeadIsRetriedWithBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPoller(t, mirror.Options{}, func(n int, r *http.Request) (*http.Response, error) {
			if n > 1000 {
				panic("it asks as fast as it can")
			}
			resp := exportAnswer(r, "5", 0)
			resp.Body = http.NoBody
			return resp, nil
		})
		assert.LessOrEqual(t, len(p.run(20*time.Second)), 12)
		assert.True(t, p.m.Stale())
		assert.Nil(t, p.m.Halted())
	})
}

// What the mirror confirms is what the upstream held when it was asked. The time
// that the answer took is part of the lag.
func TestLagCountsFromTheRequest(t *testing.T) {
	h := newHonest(t)
	f := newFeed(t, h.Lines)
	mi := newMirror(t, f.srv.URL, nil)
	f.answers(func(http.ResponseWriter, *http.Request) bool { mi.clock.add(3 * time.Second); return false })
	mi.sync()
	lag, ok := mi.m.Lag()
	assert.True(t, ok)
	assert.Equal(t, 3*time.Second, lag)
}
