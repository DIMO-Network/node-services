package mirror_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/mirror"
	"github.com/DIMO-Network/node-services/did-directory/internal/server"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An upstream that no longer has what it once showed. Each poll starts with the
// last record of the mirror's store, asked for again.

// page is a poll that is not the end of it all.
func (mi *mirrored) page() (caughtUp bool, err error) {
	mi.t.Helper()
	return mi.m.SyncPage(context.Background())
}

// halts checks that a poll ends in a halt at seq, and why.
func (mi *mirrored) halts(seq int64, reason string) {
	mi.t.Helper()
	_, err := mi.page()
	var h *mirror.Halt
	require.ErrorAs(mi.t, err, &h)
	assert.Equal(mi.t, seq, h.Seq)
	assert.Contains(mi.t, h.Reason, reason)
}

// head is where the mirror's store ends.
func (mi *mirrored) head() int64 {
	mi.t.Helper()
	seq, err := mi.st.HeadSeq(context.Background())
	require.NoError(mi.t, err)
	return seq
}

// The registry fails over to a standby that lacks its last two records, and writes
// three others. By its head it only went on. The mirror has copied the two, and one
// is a DID that never was.
func TestRewrittenLogHaltsTheMirror(t *testing.T) {
	eachMirrorStore(t, func(t *testing.T, open func() store.Store) {
		log := storetest.New(t).Log(t, hourAgo())
		kept := person(t, log).DID
		other := log.Branch()
		person(t, log)
		abandoned := person(t, log).DID
		f := newFeed(t, slices.Clone(log.Lines))
		mi := newMirror(t, f.srv.URL, open())
		mi.sync()
		require.Equal(t, http.StatusOK, mi.get("/"+abandoned).status)

		other.Wait(time.Minute)
		for range 3 {
			person(t, other)
		}
		f.serve(other.Lines)
		mi.halts(4, "another record at seq 4")
		assert.Equal(t, int64(4), mi.head(), "nothing is stored on top")
		for _, d := range []string{abandoned, kept} {
			mi.refused("/"+d, "", behind)
		}
		assert.Equal(t, http.StatusServiceUnavailable, mi.get("/ready").status)
		assert.Equal(t, "unknown", mi.sunset())

		// Nor is it after a restart.
		again := newMirror(t, f.srv.URL, open())
		again.halts(4, "another record at seq 4")
		again.refused("/"+abandoned, "", behind)
	})
}

// The record is compared as the registry writes it. Whatever differs, it isn't the
// one that the mirror holds.
func TestLastRecordIsComparedAsText(t *testing.T) {
	log := storetest.New(t).Log(t, hourAgo())
	last := person(t, log)
	resigned := last
	resigned.Receipt = storetest.Seal(t, log.Key, did.Line{Op: &last}).Op.Receipt
	for name, text := range map[string]func(string) string{
		"a blank":         func(s string) string { return strings.Replace(s, `"seq":`, `"seq": `, 1) },
		"another field":   func(s string) string { return strings.Replace(s, `{`, `{"x":1,`, 1) },
		"another receipt": func(s string) string { return strings.Replace(s, last.Receipt, resigned.Receipt, 1) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFeed(t, slices.Clone(log.Lines))
			mi := newMirror(t, f.srv.URL, nil)
			mi.sync()
			mi.sync()
			line := exportText(t, did.Line{Op: &last})
			changed := text(line)
			require.NotEqual(t, line, changed)
			f.mu.Lock()
			f.text[last.Seq] = changed
			f.mu.Unlock()
			mi.halts(last.Seq, "another record at seq 2")
		})
	}
}

func exportText(t *testing.T, l did.Line) string {
	t.Helper()
	text, err := json.Marshal(l)
	require.NoError(t, err)
	return string(text)
}

// lastAfter is the cursor of the last request for the export.
func (f *feed) lastAfter() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.afters[len(f.afters)-1]
}

// The upstream shows no record where the mirror's store ends. Then nothing it shows
// after that can be taken, and nothing says that the mirror is fresh. It may only be
// behind, so the mirror asks again.
func TestNothingAtTheLastRecordIsRetried(t *testing.T) {
	log := storetest.New(t).Log(t, hourAgo())
	held := person(t, log).DID
	start := slices.Clone(log.Lines)
	person(t, log)
	person(t, log)
	for name, tc := range map[string]struct {
		lines []did.Line
		head  int64
	}{
		"it skips the record":            {slices.Delete(slices.Clone(log.Lines), 1, 2), 4},
		"an empty page at the same head": {start[:1], 2},
		"an empty page":                  {start[:1], 9},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFeed(t, start)
			mi := newMirror(t, f.srv.URL, nil)
			mi.sync()
			mi.clock.add(4 * time.Second)
			f.serve(tc.lines)
			f.head = tc.head
			for range 3 {
				caughtUp, err := mi.page()
				require.ErrorContains(t, err, "no record at seq 2")
				assert.False(t, caughtUp)
			}
			assert.Nil(t, mi.m.Halted())
			assert.Equal(t, int64(2), mi.head())
			assert.Equal(t, http.StatusOK, mi.get("/"+held).status, "it is not stale yet")
			mi.clock.add(time.Second + time.Millisecond)
			mi.refused("/"+held, "", behind)

			f.serve(slices.Clone(log.Lines))
			mi.sync()
			assert.Equal(t, int64(4), mi.head())
			assert.Equal(t, http.StatusOK, mi.get("/"+held).status)
		})
	}
}

// Seqs skip where the registry recovered from a restore. The mirror asks for what
// comes after the seq before its last one, whether there is a record there or not.
func TestLastRecordAfterAGapInTheSeqs(t *testing.T) {
	eachMirrorStore(t, func(t *testing.T, open func() store.Store) {
		fx := storetest.New(t)
		log := fx.Log(t, hourAgo())
		person(t, log)
		start := slices.Clone(log.Lines)
		end := int64(9) // the registry had signed up to there
		recovery := log.Entry(fx.Sign(did.KindReceiptRecovery, ptr(log.At().Format("2006-01-02T15:04:05Z")), ptr(fx.Receipt2.DIDKey()), &end))
		recovery.Seq = 10
		log.Lines[2] = storetest.Seal(t, fx.Receipt2, did.Line{Entry: &recovery})
		log.Key = fx.Receipt2
		next := person(t, log)
		next.Seq = 11
		log.Lines[3] = storetest.Seal(t, fx.Receipt2, did.Line{Op: &next})

		f := newFeed(t, start)
		mi := newMirror(t, f.srv.URL, open())
		mi.sync()
		for _, upTo := range []int{3, 3, 4, 4} {
			f.serve(slices.Clone(log.Lines[:upTo]))
			before := mi.head()
			mi.sync()
			assert.Equal(t, log.Lines[upTo-1].Seq(), mi.head())
			assert.Equal(t, strconv.FormatInt(before-1, 10), f.lastAfter())
		}
		assert.Equal(t, http.StatusOK, mi.get("/"+next.DID).status)
		again := newMirror(t, f.srv.URL, open())
		again.sync()
		assert.Equal(t, http.StatusOK, again.get("/"+next.DID).status)
	})
}

// The first line of a page is one that the mirror has. A registry with the shortest
// pages still sends it something new each time.
func TestShortestPagesBringSomethingNew(t *testing.T) {
	log := storetest.New(t).Log(t, hourAgo())
	st := mirrorStore(t)
	for range 3 {
		person(t, log)
	}
	first := newMirror(t, newFeed(t, log.Lines).srv.URL, st)
	first.sync()
	app := server.New(&config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 1}, st, zerolog.Nop(), server.WithMirror(first.m))
	srv := httptest.NewServer(adaptor.FiberApp(app))
	t.Cleanup(srv.Close)
	for _, asked := range []int{1, 100} {
		next := newMirrorWith(t, nil, mirror.Options{Upstream: srv.URL, PageSize: asked}, zerolog.Nop())
		next.sync()
		assert.Equal(t, int64(4), next.head())
	}
}

// chain is a mirror that follows two others, which share a store behind one address.
type chain struct {
	a, b, next *mirrored
	central    *feed
	log        *storetest.Log
	lose       func(above int64)
	answers    atomic.Pointer[mirrored] // whose turn it is
}

func eachChain(t *testing.T, f func(t *testing.T, c *chain)) {
	eachLossyStore(t, func(t *testing.T, open func() store.Store, lose func(int64)) {
		c := &chain{log: storetest.New(t).Log(t, hourAgo()), lose: lose}
		person(t, c.log)
		c.central = newFeed(t, slices.Clone(c.log.Lines))
		c.a, c.b = newMirror(t, c.central.srv.URL, open()), newMirror(t, c.central.srv.URL, open())
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			adaptor.FiberApp(c.answers.Load().app)(w, r)
		}))
		t.Cleanup(srv.Close)
		c.next = newMirror(t, srv.URL, nil)
		f(t, c)
	})
}

// One replica passes records on. Then their database loses them, and the other
// replica answers, which never saw them. The mirror behind the two is told of less
// than before by an upstream that is honest.
func TestReplicasThatLostRecordsHaltNoChainedMirror(t *testing.T) {
	eachChain(t, func(t *testing.T, c *chain) {
		c.a.sync() // up to seq 2
		late := person(t, c.log)
		person(t, c.log)
		c.central.serve(slices.Clone(c.log.Lines))
		c.b.sync()
		c.answers.Store(c.b)
		c.next.sync()
		require.Equal(t, int64(4), c.next.head())
		require.Equal(t, http.StatusOK, c.next.get("/"+late.DID).status)

		c.lose(2)
		c.answers.Store(c.a)
		require.Equal(t, http.StatusOK, c.a.get("/export").status, "it knows of no loss")
		for range 3 {
			caughtUp, err := c.next.page()
			require.ErrorContains(t, err, "below the 4")
			assert.False(t, caughtUp)
			c.next.clock.add(time.Second)
		}
		assert.Nil(t, c.next.m.Halted())
		c.next.refused("/"+late.DID, "", behind)
		assert.Equal(t, "unknown", c.next.sunset())
		assert.Equal(t, int64(4), c.next.head(), "it keeps what it has")

		c.a.sync()
		c.next.sync()
		assert.Nil(t, c.next.m.Halted())
		assert.Equal(t, http.StatusOK, c.next.get("/"+late.DID).status)
	})
}

// An upstream that was reset stays behind. The mirror gives it as long as it gives
// itself to be stale, and says then what is wrong.
func TestResetIsNamedAfterMaxLag(t *testing.T) {
	log := storetest.New(t).Log(t, hourAgo())
	held := person(t, log).DID
	person(t, log)
	whole, reset := slices.Clone(log.Lines), log.Lines[:2]
	f := newFeed(t, whole)
	mi := newMirror(t, f.srv.URL, nil)
	mi.sync()
	less := func() {
		t.Helper()
		_, err := mi.page()
		require.ErrorContains(t, err, "below the 3")
		require.Nil(t, mi.m.Halted())
		mi.refused("/"+held, "", behind)
	}

	f.serve(reset)
	less()
	mi.clock.add(4 * time.Second)
	less()
	// It showed enough in between, and the time starts again.
	f.serve(whole)
	mi.sync()
	assert.Equal(t, http.StatusOK, mi.get("/"+held).status)
	f.serve(reset)
	mi.clock.add(4 * time.Second)
	less()
	mi.clock.add(5*time.Second - time.Millisecond)
	less()
	// A poll that shows nothing does not start it again.
	f.answers(func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(502); return true })
	_, err := mi.page()
	require.ErrorContains(t, err, "502")
	f.answers(nil)
	mi.clock.add(time.Millisecond)
	mi.halts(2, "was reset")
}
