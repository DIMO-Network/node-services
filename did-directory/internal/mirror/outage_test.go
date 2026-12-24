package mirror_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/mirror"
	"github.com/DIMO-Network/node-services/did-directory/internal/replay"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/jackc/pgx/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Here the upstream is honest, and it is the mirror's own store that fails.

// standby is a memory store that can be taken over by another one.
type standby struct{ store.Store }

// eachLossyStore runs f with a mirror's store that can lose every record above a
// seq, as one does that fails over to an asynchronous standby, or that is
// restored. open opens it again, as a restarted mirror does.
func eachLossyStore(t *testing.T, f func(t *testing.T, open func() store.Store, lose func(above int64))) {
	t.Run("memory", func(t *testing.T) {
		st := &standby{mirrorStore(t)}
		f(t, func() store.Store { return st }, func(above int64) {
			lines, err := st.Export(context.Background(), 0, int(above))
			require.NoError(t, err)
			next := mirrorStore(t)
			a := replay.New(next, did.NetworkProd, 0, nil)
			for _, l := range lines {
				require.NoError(t, a.Apply(context.Background(), l.Seq()-1, l))
			}
			st.Store = next
		})
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := storetest.Schema(t)
		f(t, func() store.Store {
			st, err := store.NewPostgresStore(context.Background(), dsn, storetest.New(t).MirrorOptions(), zerolog.Nop())
			require.NoError(t, err)
			t.Cleanup(func() { _ = st.Close() })
			return st
		}, func(above int64) {
			ctx := context.Background()
			conn, err := pgx.Connect(ctx, dsn)
			require.NoError(t, err)
			defer func() { _ = conn.Close(ctx) }()
			for _, table := range []string{"operations", "registry_entries"} {
				_, err = conn.Exec(ctx, "DELETE FROM "+table+" WHERE seq > $1", above)
				require.NoError(t, err)
			}
		})
	})
}

// lossyMirror has a mirror that holds a log in which a key was rotated (seq 3) and
// then a sunset set (seq 4), the records that its store will lose.
type lossyMirror struct {
	*mirrored
	t        *testing.T
	log      *storetest.Log
	feed     *feed
	st       *hookedStore
	open     func() store.Store
	lose     func(above int64)
	alice    string
	old, new key
}

const sunset2100 = "2100-01-01T00:00:00Z"

func eachLossyMirror(t *testing.T, f func(t *testing.T, l *lossyMirror)) {
	eachLossyStore(t, func(t *testing.T, open func() store.Store, lose func(int64)) {
		fx := storetest.New(t)
		l := &lossyMirror{t: t, log: fx.Log(t, hourAgo()), open: open, lose: lose, old: newKey(t), new: newKey(t)}
		genesis := l.log.Person(l.old, l.old.did, nil)
		l.log.Person(l.old, l.new.did, &genesis)
		l.log.Entry(fx.Sign(did.KindSunset, ptr(sunset2100), nil, nil))
		l.alice = genesis.DID
		l.feed = newFeed(t, slices.Clone(l.log.Lines))
		l.st = &hookedStore{Store: open(), before: map[string]func(){}}
		l.mirrored = newMirror(t, l.feed.srv.URL, l.st)
		l.sync()
		l.whole(4)
		f(t, l)
	})
}

// whole checks that the store has every record up to seq n, and that the mirror
// serves what they say.
func (l *lossyMirror) whole(n int) {
	l.t.Helper()
	l.holds(l.mirrored, n)
	again := newMirror(l.t, l.feed.srv.URL, l.open())
	again.sync()
	l.holds(again, n)
}

func (l *lossyMirror) holds(mi *mirrored, n int) {
	l.t.Helper()
	lines, err := mi.st.Export(context.Background(), 0, 100)
	require.NoError(l.t, err)
	var seqs, want []int64
	for i := range n {
		want = append(want, int64(i+1))
	}
	for _, line := range lines {
		seqs = append(seqs, line.Seq())
	}
	assert.Equal(l.t, want, seqs)
	got := mi.get("/" + l.alice + "/data")
	assert.Equal(l.t, http.StatusOK, got.status, got.body)
	assert.Contains(l.t, got.body, l.new.did)
	assert.NotContains(l.t, got.body, l.old.did)
	assert.Equal(l.t, sunset2100, mi.sunset())
}

// refusesAll checks that the mirror neither serves the rotated-away key nor says
// that there is no sunset.
func (l *lossyMirror) refusesAll() {
	l.t.Helper()
	l.refused("/"+l.alice+"/data", "", behind)
	l.refused("/registry/entries", "", behind)
	assert.Equal(l.t, "unknown", l.sunset())
	assert.Nil(l.t, l.m.Halted())
}

func (l *lossyMirror) page() (bool, error) { return l.m.SyncPage(context.Background()) }

// A store that lost its last records is behind, whatever the mirror remembers of
// them. The next poll starts from what is there and fetches them again.
func TestStoreThatLostRecordsIsFilledAgain(t *testing.T) {
	eachLossyMirror(t, func(t *testing.T, l *lossyMirror) {
		l.lose(2)
		l.sync()
		l.whole(4)

		// With something new to fetch as well.
		l.lose(3)
		person(t, l.log)
		l.feed.serve(slices.Clone(l.log.Lines))
		l.sync()
		l.whole(5)

		l.lose(0)
		l.sync()
		l.whole(5)
	})
}

// The central registry and the mirror's store are restored together, to the same
// point or to two that are close. The mirror is not told of less than it holds, so
// that is no reset.
func TestStoreRestoredWithItsUpstream(t *testing.T) {
	eachLossyMirror(t, func(t *testing.T, l *lossyMirror) {
		l.lose(2)
		l.feed.serve(l.log.Lines[:3])
		l.sync()
		assert.Equal(t, int64(3), l.m.Applied())
		l.feed.serve(slices.Clone(l.log.Lines))
		l.sync()
		l.whole(4)

		l.feed.serve(l.log.Lines[:3])
		_, err := l.page()
		require.ErrorContains(t, err, "was reset")
	})
}

// A mirror that has not caught up knows a reset too, by what it applied.
func TestResetWhileCatchingUp(t *testing.T) {
	h := newHonest(t)
	f := newFeed(t, h.Lines[:3])
	f.head = int64(len(h.Lines))
	mi := newMirror(t, f.srv.URL, nil)
	caughtUp, err := mi.m.SyncPage(context.Background())
	require.NoError(t, err)
	require.False(t, caughtUp)
	f.serve(h.Lines[:2])
	_, err = mi.m.SyncPage(context.Background())
	require.ErrorContains(t, err, "was reset")
}

// Until they are fetched the mirror is not fresh, even if it was a second ago.
func TestStoreThatLostRecordsIsNotServed(t *testing.T) {
	eachLossyMirror(t, func(t *testing.T, l *lossyMirror) {
		l.lose(2)
		l.feed.answers(func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(502); return true })
		_, err := l.page()
		require.Error(t, err)
		l.refusesAll()

		// An upstream that holds back what was lost.
		l.feed.answers(func(w http.ResponseWriter, _ *http.Request) bool {
			w.Header().Set("Content-Type", "application/jsonl")
			w.Header().Set(mirror.SeqHeader, "4")
			return true
		})
		caughtUp, err := l.page()
		assert.Error(t, err)
		assert.False(t, caughtUp)
		l.refusesAll()

		l.feed.answers(nil)
		l.sync()
		l.whole(4)
	})
}

// The records go while a page is applied, before one read of the store or
// another. What comes next in the page must not close the gap: nobody would ever
// ask for what is missing.
func TestNothingIsStoredOverAGap(t *testing.T) {
	for _, method := range []string{"HeadSeq", "Registry", "Exists"} {
		t.Run("before "+method, func(t *testing.T) {
			eachLossyMirror(t, func(t *testing.T, l *lossyMirror) {
				person(t, l.log) // seq 5
				person(t, l.log)
				l.feed.serve(slices.Clone(l.log.Lines))
				// The first call of Exists is for seq 5, in the page.
				l.st.before["Exists"] = func() {
					l.st.before[method] = func() { l.lose(2) }
				}
				if method == "Exists" {
					l.st.before["Exists"] = func() { l.lose(2) }
				}
				for i := 0; ; i++ {
					require.Less(t, i, 10, "it never catches up")
					caughtUp, _ := l.page()
					assert.Nil(t, l.m.Halted())
					lines, err := l.st.Export(context.Background(), 0, 100)
					require.NoError(t, err)
					require.Equal(t, int64(len(lines)), lines[len(lines)-1].Seq(), "there is a gap")
					if caughtUp {
						break
					}
				}
				assert.Empty(t, l.st.before)
				l.whole(6)
			})
		})
	}
}

// The records go between the last one of a page and the moment the mirror says
// that it is caught up.
func TestFreshnessIsTheStoresNotTheMirrors(t *testing.T) {
	eachLossyMirror(t, func(t *testing.T, l *lossyMirror) {
		l.st.before["Registry"] = func() { l.lose(2) }
		caughtUp, err := l.page() // nothing new
		assert.Empty(t, l.st.before)
		assert.False(t, caughtUp)
		assert.Error(t, err)
		_, err = l.page()
		require.NoError(t, err)
		l.whole(4)
	})
}

// A mirror that follows this one stops for good at an export that ends before what
// it has: that is a registry which was reset. So it is not shown one, not even
// before this mirror has noticed what its store lost.
func TestStoreThatLostRecordsHaltsNoChainedMirror(t *testing.T) {
	eachLossyMirror(t, func(t *testing.T, l *lossyMirror) {
		srv := httptest.NewServer(adaptor.FiberApp(l.app))
		t.Cleanup(srv.Close)
		next := newMirror(t, srv.URL, nil)
		next.sync()
		l.lose(2)
		assert.False(t, l.m.Stale(), "it has not noticed")
		_, err := next.m.SyncPage(context.Background())
		require.ErrorContains(t, err, "503")
		l.refused("/export", "", behind)
		assert.Nil(t, next.m.Halted())
		l.sync()
		next.sync()
		l.holds(next, 4)
	})
}

// headChanged is a store that says another replica was first, and is where it was.
type headChanged struct{ store.Store }

func (headChanged) Replicate(context.Context, did.OpLine, store.AppendRequest, int64, int64) error {
	return store.ErrHeadChanged
}

// A lost race moves the store on, so the next page can follow at once. If the
// store is where it was the mirror waits, or it would ask as fast as it can.
func TestNoProgressIsRetriedWithBackoff(t *testing.T) {
	h := newHonest(t)
	f := newFeed(t, h.Lines)
	mi := newMirror(t, f.srv.URL, &headChanged{mirrorStore(t)})
	caughtUp, err := mi.m.SyncPage(context.Background())
	assert.ErrorIs(t, err, replay.ErrOvertaken)
	assert.False(t, caughtUp)
	assert.Nil(t, mi.m.Halted())
	assert.Equal(t, int64(1), mi.m.Applied())
}

// A mirror without a single entry has not seen the start of any log, so it cannot
// say that there is no sunset, nor that a DID does not exist.
func TestMirrorWithoutEntriesServesNothing(t *testing.T) {
	f := newFeed(t, nil)
	mi := newMirror(t, f.srv.URL, nil)
	mi.sync()
	assert.False(t, mi.m.Stale())
	mi.refused("/"+nobody, "", "no registry entry")
	mi.refused("/registry/entries", "", "no registry entry")
	mi.refused("/export", "", "no registry entry")
	assert.Equal(t, "unknown", mi.sunset())
	f.serve(storetest.New(t).Log(t, hourAgo()).Lines)
	mi.sync()
	assert.Equal(t, http.StatusOK, mi.get("/registry/entries").status)
	assert.Equal(t, "none", mi.sunset())
}

type unreachable struct {
	store.Store
	down bool
}

func (s *unreachable) Ping(ctx context.Context) error {
	if s.down {
		return io.ErrUnexpectedEOF
	}
	return s.Store.Ping(ctx)
}

// Whoever sends reads to a mirror asks /ready first. It says no as long as the
// mirror refuses them, and from the moment it halts, when it will refuse them soon.
// /health answers all the while.
func TestReady(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, hourAgo())
	person(t, log)
	ready := func(mi *mirrored, want string) {
		t.Helper()
		assert.Equal(t, http.StatusOK, mi.get("/health").status)
		got := mi.get("/ready")
		if want == "" {
			assert.Equal(t, http.StatusOK, got.status, got.body)
			assert.Equal(t, mi.get("/health").body, got.body)
			return
		}
		assert.Equal(t, http.StatusServiceUnavailable, got.status)
		assert.Contains(t, got.body, want)
	}

	f := newFeed(t, log.Lines)
	mi := newMirror(t, f.srv.URL, nil)
	ready(mi, behind)
	mi.sync()
	ready(mi, "")
	mi.clock.add(5 * time.Second)
	ready(mi, "")
	mi.clock.add(time.Millisecond)
	ready(mi, behind)
	mi.sync()
	ready(mi, "")
	bad := *log.Lines[1].Op
	bad.Seq = 3
	f.serve(append(slices.Clip(log.Lines), did.Line{Op: &bad}))
	_, err := mi.m.SyncPage(context.Background())
	require.Error(t, err)
	assert.False(t, mi.m.Stale())
	ready(mi, "halted at seq 3")

	mi = newPinned(t, newFeed(t, log.Lines), pinnedTo(fx.Pins, 3, "x"))
	mi.sync()
	ready(mi, notPinned)
	mi = newMirror(t, newFeed(t, nil).srv.URL, nil)
	mi.sync()
	ready(mi, "no registry entry")

	// Without its store it can answer nothing, and /health says so too.
	broken := &unreachable{Store: mirrorStore(t)}
	mi = newMirror(t, newFeed(t, log.Lines).srv.URL, broken)
	mi.sync()
	ready(mi, "")
	broken.down = true
	assert.Equal(t, http.StatusServiceUnavailable, mi.get("/ready").status)
}
