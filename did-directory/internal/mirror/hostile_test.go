package mirror_test

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/mirror"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Here the mirror's upstream is not the registry, but somebody who sits between
// the two, with or without the registry's receipt key.

// hourAgo is where the logs here start: whole seconds, and in no mirror's future.
func hourAgo() time.Time { return time.Now().UTC().Truncate(time.Second).Add(-time.Hour) }

func mldsa87(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	return k
}

func pqKey(t *testing.T) key {
	t.Helper()
	s, dk := optest.NewPQSigner(t)
	return key{s, dk}
}

// person adds a DID of its own to log.
func person(t *testing.T, log *storetest.Log) did.OpLine {
	t.Helper()
	k := newKey(t)
	return log.Person(k, k.did, nil)
}

// haltsAt syncs a mirror of lines, which must stop at the record of bad for the
// reason given, with nothing stored from there on.
func haltsAt(t *testing.T, f *feed, bad did.Line, reason string) {
	t.Helper()
	mi := newMirror(t, f.srv.URL, nil)
	_, err := mi.m.SyncPage(context.Background())
	var h *mirror.Halt
	require.ErrorAs(t, err, &h)
	assert.Equal(t, bad.Seq(), h.Seq, h.Reason)
	assert.Contains(t, h.Reason, reason)
	if bad.Op != nil {
		assert.Equal(t, bad.Op.DID, h.DID)
		assert.Equal(t, bad.Op.CID, h.CID)
	}
	for range 2 {
		var last int64
		for _, l := range f.lines {
			if l.Seq() == bad.Seq() {
				break
			}
			last = l.Seq()
		}
		seq, err := mi.st.HeadSeq(context.Background())
		require.NoError(t, err)
		assert.Equal(t, last, seq, "nothing is stored from the bad record on")
		assert.Equal(t, last, mi.m.Applied())
		_, err = mi.m.SyncPage(context.Background())
		assert.ErrorAs(t, err, &h, "it stays halted")
	}
	assert.True(t, mi.m.Stale())
}

// honest is a log with every kind of record that the forgeries here start from.
type honest struct {
	fx *storetest.Fixture
	*storetest.Log
	alice, dora key // dora's DID is locked from its genesis on
}

func newHonest(t *testing.T) *honest {
	h := &honest{fx: storetest.New(t), alice: newKey(t), dora: pqKey(t)}
	h.Log = h.fx.Log(t, hourAgo())
	genesis := h.Person(h.alice, h.alice.did, nil) // seq 2
	h.Person(h.alice, h.alice.did, &genesis)
	dora := h.Person(h.dora, h.dora.did, nil) // seq 4
	h.SunsetNow()
	dora = h.Person(h.dora, h.dora.did, &dora) // seq 6
	h.Entry(h.fx.Sign(did.KindReceiptKey, nil, ptr(h.fx.Receipt2.DIDKey()), nil))
	h.Person(h.dora, h.dora.did, &dora) // seq 8
	return h
}

func (h *honest) line(seq int64) did.Line { return h.Lines[seq-1] }

// Whatever an upstream sends that the registry did not is a halt, and the reason
// names the rule. sealed says that it has the registry's receipt key: the rest of
// the rules hold then too.
func TestHostileUpstreamHaltsTheMirror(t *testing.T) {
	op := func(edit func(l *did.OpLine)) func(*testing.T, *honest, did.Line) did.Line {
		return func(_ *testing.T, _ *honest, l did.Line) did.Line {
			line := *l.Op
			edit(&line)
			return did.Line{Op: &line}
		}
	}
	entry := func(e did.SignedEntry, l did.Line) did.Line {
		return did.Line{Entry: &did.EntryLine{Seq: l.Seq(), Entry: e.Entry, Sigs: e.Sigs, CreatedAt: l.CreatedAt()}}
	}
	// The entries before seq 5 and before seq 7, to sign another one after.
	afterFirst := func(t *testing.T) *storetest.Fixture { return storetest.New(t) }
	afterSunset := func(t *testing.T, h *honest) *storetest.Fixture {
		fx := storetest.New(t)
		e := h.line(5).Entry.Entry
		require.Equal(t, e, fx.Sign(e.Kind, e.Value, e.Key, e.LastSeq).Entry)
		return fx
	}

	for name, tc := range map[string]struct {
		seq    int64
		sealed bool
		forge  func(t *testing.T, h *honest, l did.Line) did.Line
		want   error
	}{
		"no receipt": {3, false, op(func(l *did.OpLine) { l.Receipt = "" }), did.ErrReceipt},
		"another createdAt": {3, false, op(func(l *did.OpLine) {
			l.CreatedAt = strings.Replace(l.CreatedAt, ".000000Z", ".000001Z", 1)
		}), did.ErrReceipt},
		"another good signature for the same CID": {3, false, func(t *testing.T, h *honest, l did.Line) did.Line {
			line := *l.Op
			optest.Sign(t, h.alice, &line.Operation)
			require.NotEqual(t, l.Op.Operation.Sig, line.Operation.Sig)
			return did.Line{Op: &line}
		}, did.ErrReceipt},
		"another record's receipt": {3, false, func(_ *testing.T, h *honest, l did.Line) did.Line {
			line := *l.Op
			line.Receipt = h.line(2).Op.Receipt
			return did.Line{Op: &line}
		}, did.ErrReceipt},
		"a key that is no receipt key": {3, false, func(t *testing.T, h *honest, l did.Line) did.Line {
			return storetest.Seal(t, h.fx.Receipt2, l)
		}, did.ErrReceipt},
		"no sunset where there is one":      {6, true, op(func(l *did.OpLine) { l.PQSunset = nil }), did.ErrReceipt},
		"a sunset where there is none":      {3, true, op(func(l *did.OpLine) { l.PQSunset = ptr("2100-01-01T00:00:00Z") }), did.ErrReceipt},
		"a CID that is not the operation's": {3, true, op(func(l *did.OpLine) { l.CID = *l.Operation.Prev }), did.ErrReceipt},
		"an entry without a receipt": {5, false, func(_ *testing.T, _ *honest, l did.Line) did.Line {
			e := *l.Entry
			e.Receipt = ""
			return did.Line{Entry: &e}
		}, did.ErrReceipt},
		"the time of the record before": {3, true, func(_ *testing.T, h *honest, l did.Line) did.Line {
			line := *l.Op
			line.CreatedAt = h.line(2).CreatedAt()
			return did.Line{Op: &line}
		}, did.ErrCreatedAtOrder},
		"an entry before the record before": {5, true, func(_ *testing.T, h *honest, l did.Line) did.Line {
			e := *l.Entry
			e.CreatedAt = h.line(3).CreatedAt()
			return did.Line{Entry: &e}
		}, did.ErrCreatedAtOrder},
		"a createdAt in another form": {3, false, op(func(l *did.OpLine) { l.CreatedAt = strings.Replace(l.CreatedAt, ".000000Z", "Z", 1) }), did.ErrCreatedAtFormat},
		"an entry's createdAt in another one": {5, false, func(_ *testing.T, _ *honest, l did.Line) did.Line {
			e := *l.Entry
			e.CreatedAt = strings.Replace(e.CreatedAt, "Z", "+00:00", 1)
			return did.Line{Entry: &e}
		}, did.ErrCreatedAtFormat},
		"an entry's number left out": {5, true, func(t *testing.T, _ *honest, l did.Line) did.Line {
			fx := afterFirst(t)
			fx.Sign(did.KindSunset, ptr("2100-01-01T00:00:00Z"), nil, nil)
			return entry(fx.Sign(did.KindSunset, ptr("2099-01-01T00:00:00Z"), nil, nil), l)
		}, did.ErrRegistryEntry},
		"an entry that no root signed": {5, true, func(t *testing.T, _ *honest, l did.Line) did.Line {
			key, err := didkey.NewMLDSASigner(mldsa87(t))
			require.NoError(t, err)
			return entry(afterFirst(t).Sign(did.KindSunset, ptr("2100-01-01T00:00:00Z"), nil, nil, key), l)
		}, did.ErrRegistryEntry},
		"an entry with another one's signature": {5, true, func(_ *testing.T, h *honest, l did.Line) did.Line {
			e := *l.Entry
			e.Sigs = h.line(1).Entry.Sigs
			return did.Line{Entry: &e}
		}, did.ErrRegistryEntry},
		"a sunset moved after it passed": {7, true, func(t *testing.T, h *honest, l did.Line) did.Line {
			return entry(afterSunset(t, h).Sign(did.KindSunset, ptr("2100-01-01T00:00:00Z"), nil, nil), l)
		}, did.ErrSunsetChange},
		"a sunset cleared after it passed": {7, true, func(t *testing.T, h *honest, l did.Line) did.Line {
			return entry(afterSunset(t, h).Sign(did.KindSunset, nil, nil, nil), l)
		}, did.ErrSunsetChange},
		"a classical signature after the sunset": {6, true, func(t *testing.T, h *honest, l did.Line) did.Line {
			line := *l.Op
			op := personUpdate(t, h.alice, h.alice, h.line(3).Op.CID)
			cid, err := did.ComputeCID(op)
			require.NoError(t, err)
			line.DID, line.CID, line.Operation = h.line(3).Op.DID, cid, *op
			return did.Line{Op: &line}
		}, did.ErrClassicalAfterSunset},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newHonest(t)
			lines := slices.Clone(h.Lines)
			bad := tc.forge(t, h, lines[tc.seq-1])
			if tc.sealed {
				bad = storetest.Seal(t, h.fx.Receipt, bad)
			}
			lines[tc.seq-1] = bad
			haltsAt(t, newFeed(t, lines), bad, tc.want.Error())
		})
	}
}

// The log that the forgeries start from is good as it is.
func TestHonestLogIsApplied(t *testing.T) {
	h := newHonest(t)
	mi := newMirror(t, newFeed(t, h.Lines).srv.URL, nil)
	mi.sync()
	assert.Equal(t, int64(8), mi.m.Applied())
}

// Edits to the text of a line, which the structs above cannot make.
func TestLineInAnotherTextHaltsTheMirror(t *testing.T) {
	h := newHonest(t)
	text := func(seq int64) string {
		raw, err := json.Marshal(h.line(seq))
		require.NoError(t, err)
		return string(raw)
	}
	for name, tc := range map[string]struct {
		seq      int64
		old, new string
		want     string
	}{
		"a key it does not know":         {3, `"receipt":`, `"note":"x","receipt":`, did.ErrUnknownField.Error()},
		"one in the operation":           {3, `"prev":`, `"pq":true,"prev":`, did.ErrUnknownField.Error()},
		"a key twice":                    {3, `"cid":`, `"cid":"x","cid":`, did.ErrUnknownField.Error()},
		"a key in the wrong case":        {3, `"pqSunset":`, `"pqsunset":`, did.ErrUnknownField.Error()},
		"a key of an entry it lacks":     {5, `"lastSeq":`, `"until":1,"lastSeq":`, did.ErrUnknownField.Error()},
		"a field left out":               {3, `"pqSunset":null,`, ``, did.ErrNonCanonical.Error()},
		"a field of an entry left out":   {5, `"key":null,`, ``, did.ErrNonCanonical.Error()},
		"a line that is no JSON, closed": {3, `{"seq":3,`, ``, "does not decode"},
	} {
		t.Run(name, func(t *testing.T) {
			was := text(tc.seq)
			require.Contains(t, was, tc.old)
			f := newFeed(t, h.Lines)
			f.text[tc.seq] = strings.Replace(was, tc.old, tc.new, 1)
			mi := newMirror(t, f.srv.URL, nil)
			_, err := mi.m.SyncPage(context.Background())
			var halt *mirror.Halt
			require.ErrorAs(t, err, &halt)
			assert.Contains(t, halt.Reason, tc.want)
			assert.Equal(t, tc.seq-1, mi.m.Applied())
		})
	}
}

// A line that is held back shows at the next one that depends on it.
func TestDroppedLineHaltsTheMirror(t *testing.T) {
	h := newHonest(t)
	for dropped, tc := range map[int64]struct {
		at     int64
		reason string
	}{
		1: {2, did.ErrReceipt.Error()}, // the receipt key
		2: {3, "invalid create operation"},
		5: {6, did.ErrReceipt.Error()}, // the sunset
		6: {8, "prev CID does not match"},
	} {
		t.Run(strconv.FormatInt(dropped, 10), func(t *testing.T) {
			lines := slices.Delete(slices.Clone(h.Lines), int(dropped)-1, int(dropped))
			haltsAt(t, newFeed(t, lines), h.line(tc.at), tc.reason)
		})
	}
}

// G1. A key that no longer controls a DID, or that a quantum computer found, signs
// a change to a DID with post-quantum keys. No receipt helps it, neither the
// registry's own nor another key's.
func TestForgedClassicalChangeToLockedDIDHaltsTheMirror(t *testing.T) {
	for name, tc := range map[string]struct {
		key  func(*storetest.Fixture) didkey.Signer
		want error
	}{
		"with the registry's receipt key": {func(fx *storetest.Fixture) didkey.Signer { return fx.Receipt }, did.ErrClassicalOnLocked},
		"with a stranger's":               {func(fx *storetest.Fixture) didkey.Signer { return fx.Receipt2 }, did.ErrReceipt},
	} {
		t.Run(name, func(t *testing.T) {
			fx := storetest.New(t)
			log := fx.Log(t, hourAgo())
			old, pq := newKey(t), pqKey(t)
			genesis := log.Person(old, old.did, nil)
			lock := log.Person(old, pq.did, &genesis)
			honest := log.Branch()
			log.Key = tc.key(fx)
			log.Person(old, old.did, &lock) // the forgery
			log.Key = fx.Receipt
			person(t, log)
			haltsAt(t, newFeed(t, log.Lines), log.Lines[3], tc.want.Error())

			honest.Person(pq, pq.did, &lock)
			mi := newMirror(t, newFeed(t, honest.Lines).srv.URL, nil)
			mi.sync()
		})
	}
}

// A receipt key vouches for nothing above the lastSeq it was retired at, whether
// an entry of its own retired it or a recovery did. What it signed up to there
// stays good for every mirror to come.
func TestReceiptFromARetiredKeyHaltsTheMirror(t *testing.T) {
	for name, retire := range map[string]func(*storetest.Fixture, *storetest.Log){
		"retired": func(fx *storetest.Fixture, log *storetest.Log) {
			log.Entry(fx.Sign(did.KindReceiptKey, nil, ptr(fx.Receipt2.DIDKey()), nil))
			last := int64(len(log.Lines))
			log.Key = fx.Receipt2
			log.Entry(fx.Sign(did.KindReceiptKey, nil, ptr(fx.Receipt.DIDKey()), &last))
		},
		"replaced by a recovery": func(fx *storetest.Fixture, log *storetest.Log) {
			last := int64(len(log.Lines))
			log.Key = fx.Receipt2
			log.Entry(fx.Sign(did.KindReceiptRecovery, ptr(log.At().Format("2006-01-02T15:04:05Z")), ptr(fx.Receipt2.DIDKey()), &last))
		},
	} {
		t.Run(name, func(t *testing.T) {
			fx := storetest.New(t)
			log := fx.Log(t, hourAgo())
			k := newKey(t)
			one := log.Person(k, k.did, nil)
			two := log.Person(k, k.did, &one)
			retire(fx, log)
			log.Person(k, k.did, &two)
			person(t, log)
			at := len(log.Lines) - 2
			mi := newMirror(t, newFeed(t, log.Lines).srv.URL, nil)
			mi.sync()
			assert.Equal(t, int64(len(log.Lines)), mi.m.Applied())

			lines := slices.Clone(log.Lines)
			lines[at] = storetest.Seal(t, fx.Receipt, lines[at])
			haltsAt(t, newFeed(t, lines), lines[at], did.ErrReceiptRevoked.Error())
		})
	}
}

// Whoever has the receipt key can feed a mirror a record that the registry never
// wrote, and the mirror cannot tell. The entry that retires the key says where its
// honest records end, so it stops every mirror that holds a later one.
func TestMirrorThatTookAForgedRecordHaltsOnTheRetire(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, hourAgo())
	k := newKey(t)
	log.Person(k, k.did, nil)
	log.Entry(fx.Sign(did.KindReceiptKey, nil, ptr(fx.Receipt2.DIDKey()), nil))
	person(t, log) // the forgery, with the old key
	log.Key = fx.Receipt2
	person(t, log)
	log.Entry(fx.Sign(did.KindReceiptKey, nil, ptr(fx.Receipt.DIDKey()), ptr(int64(3))))
	person(t, log)

	f := newFeed(t, log.Lines[:5])
	mi := newMirror(t, f.srv.URL, nil)
	mi.sync()
	registry := slices.Delete(slices.Clone(log.Lines), 3, 4) // seqs may skip
	f.serve(registry[:4])
	mi.sync()
	assert.Equal(t, int64(5), mi.m.Applied(), "nothing shows yet")
	f.serve(registry)
	_, err := mi.m.SyncPage(context.Background())
	var h *mirror.Halt
	require.ErrorAs(t, err, &h)
	assert.Equal(t, int64(6), h.Seq)
	assert.Contains(t, h.Reason, did.ErrRegistryEntry.Error())
	assert.Equal(t, int64(5), mi.m.Applied())

	again := newMirror(t, f.srv.URL, nil)
	again.sync()
	assert.Equal(t, int64(7), again.m.Applied())

	// If the forgery is the last record that a mirror holds, the registry has none
	// there. The mirror does not get to the entry, nor is it fresh any more.
	f = newFeed(t, log.Lines[:4])
	mi = newMirror(t, f.srv.URL, nil)
	mi.sync()
	f.serve(registry)
	_, err = mi.page()
	require.ErrorContains(t, err, "no record at seq 4")
	assert.Equal(t, int64(4), mi.head())
}

// ---------------------------------------------------------------- pauses

func (mi *mirrored) status() mirror.Status {
	mi.t.Helper()
	var health struct {
		Mirror mirror.Status `json:"mirror"`
	}
	got := mi.get("/health")
	require.Equal(mi.t, http.StatusOK, got.status, got.body)
	require.NoError(mi.t, json.Unmarshal([]byte(got.body), &health))
	return health.Mirror
}

// A record from more than five minutes ahead is no lie: one of the two clocks is
// off. The mirror waits for it, says since when, and goes on by itself.
func TestFutureRecordPausesAndResumes(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, hourAgo())
	k := newKey(t)
	one := log.Person(k, k.did, nil)
	log.Wait(time.Hour + 19*time.Minute)
	log.Person(k, k.did, &one)
	person(t, log)
	mi := newMirror(t, newFeed(t, log.Lines).srv.URL, nil)

	began := mi.clock.now()
	for range 3 {
		_, err := mi.m.SyncPage(context.Background())
		require.ErrorIs(t, err, did.ErrCreatedAtFuture)
		assert.Nil(t, mi.m.Halted())
		assert.Equal(t, int64(2), mi.m.Applied())
		s := mi.status()
		require.NotNil(t, s.PausedSince)
		assert.True(t, began.Equal(*s.PausedSince), "%s, not %s", s.PausedSince, began)
		assert.Equal(t, int64(4), s.UpstreamSeq)
		assert.True(t, s.Stale)
		mi.clock.add(5 * time.Minute)
	}
	mi.sync()
	assert.Equal(t, int64(4), mi.m.Applied())
	assert.Nil(t, mi.status().PausedSince)
	assert.False(t, mi.m.Stale())
}

// logBuffer is a log that another goroutine writes.
type logBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logBuffer) count(text string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Count(l.b.String(), text)
}

// A pause that lasts is for somebody to look at, so it is logged as an error after
// a quarter of an hour, and not before.
func TestLongPauseIsLoggedAsAnError(t *testing.T) {
	log := storetest.New(t).Log(t, time.Now().Add(time.Hour))
	f := newFeed(t, log.Lines)
	clk, logged := newClock(), &logBuffer{}
	m := mirror.New(mirrorStore(t), mirror.Options{Network: did.NetworkProd, RootPins: storetest.New(t).Pins, Upstream: f.srv.URL,
		PollInterval: time.Millisecond, MaxLag: time.Second, Now: clk.now}, zerolog.New(logged))
	require.NoError(t, m.Init(context.Background()))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	const warned, failed = `"level":"warn"`, `"level":"error"`
	require.Eventually(t, func() bool { return logged.count(warned) >= 2 }, 5*time.Second, time.Millisecond)
	clk.add(15*time.Minute - time.Second)
	n := logged.count(warned)
	require.Eventually(t, func() bool { return logged.count(warned) >= n+2 }, 5*time.Second, time.Millisecond)
	assert.Zero(t, logged.count(failed))
	clk.add(time.Second)
	require.Eventually(t, func() bool { return logged.count(failed) > 0 }, 5*time.Second, time.Millisecond)
	assert.Positive(t, logged.count("Mirror paused"))
	assert.Nil(t, m.Halted())
}

// ---------------------------------------------------------------- broken answers

// An export that was cut short, or that is no export, says nothing about the
// registry. The lines that came whole are applied, and the rest is asked for
// again.
func TestTruncatedExportRetries(t *testing.T) {
	h := newHonest(t)
	var body bytes.Buffer
	var ends []int // of each line, its line break included
	for _, l := range h.Lines {
		raw, err := json.Marshal(l)
		require.NoError(t, err)
		body.Write(raw)
		body.WriteByte('\n')
		ends = append(ends, body.Len())
	}
	whole := body.Bytes()
	const jsonl = "application/jsonl"
	for name, tc := range map[string]struct {
		status, length int // length is the Content-Length
		contentType    string
		body           []byte
		applied        int64
	}{
		"cut in a line":                        {200, len(whole), jsonl, whole[:ends[2]+20], 3},
		"cut after a line":                     {200, len(whole), jsonl, whole[:ends[2]], 3},
		"cut in a line, by its length too":     {200, ends[2] + 20, jsonl, whole[:ends[2]+20], 3},
		"cut before the last line break":       {200, ends[2] - 1, jsonl, whole[:ends[2]-1], 2},
		"cut in the first line":                {200, 1, jsonl, whole[:1], 0},
		"an error, with a body like an export": {502, len(whole), jsonl, whole, 0},
		"a page of a proxy":                    {200, 30, "text/html", []byte("<html><body>\nhello\n</body>\n\n\n"), 0},
		"an export in another type":            {200, len(whole), "application/json", whole, 0},
		"an export without a type":             {200, len(whole), "", whole, 0},
	} {
		t.Run(name, func(t *testing.T) {
			var healed bool
			f := newFeed(t, h.Lines)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if healed {
					f.srv.Config.Handler.ServeHTTP(w, r)
					return
				}
				w.Header()["Content-Type"] = nil // no guess
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				w.Header().Set(mirror.SeqHeader, "8")
				w.Header().Set("Content-Length", strconv.Itoa(tc.length))
				w.WriteHeader(tc.status)
				_, _ = w.Write(tc.body)
			}))
			t.Cleanup(srv.Close)
			mi := newMirror(t, srv.URL, nil)
			caughtUp, err := mi.m.SyncPage(context.Background())
			assert.Error(t, err)
			assert.False(t, caughtUp)
			assert.Nil(t, mi.m.Halted())
			assert.Equal(t, tc.applied, mi.m.Applied())
			healed = true
			mi.sync()
			assert.Equal(t, int64(8), mi.m.Applied())
		})
	}
}

// ---------------------------------------------------------------- replicas

// eachMirrorStore runs f with a store that several replicas open.
func eachMirrorStore(t *testing.T, f func(t *testing.T, open func() store.Store)) {
	t.Run("memory", func(t *testing.T) {
		shared := mirrorStore(t)
		f(t, func() store.Store {
			st, err := shared.Reopen(storetest.New(t).MirrorOptions())
			require.NoError(t, err)
			return st
		})
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := storetest.Schema(t)
		f(t, func() store.Store {
			st, err := store.NewPostgresStore(context.Background(), dsn, storetest.New(t).MirrorOptions(), zerolog.Nop())
			require.NoError(t, err)
			t.Cleanup(func() { _ = st.Close() })
			return st
		})
	})
}

// Replicas that share a store take turns. What one is sent is held against what
// the store has by then, not against what this replica remembers.
func TestTwoReplicasSharingAStore(t *testing.T) {
	eachMirrorStore(t, func(t *testing.T, open func() store.Store) {
		ctx := context.Background()
		fx := storetest.New(t)
		log := fx.Log(t, hourAgo())
		k := newKey(t)
		one := log.Person(k, k.did, nil)
		fa, fb, fc := newFeed(t, log.Lines), newFeed(t, log.Lines), newFeed(t, log.Lines)
		a, b, c := newMirror(t, fa.srv.URL, open()), newMirror(t, fb.srv.URL, open()), newMirror(t, fc.srv.URL, open())
		a.sync()
		b.sync()
		c.sync()
		assert.Equal(t, int64(2), b.m.Applied(), "they hold the same")

		// a alone goes on, to an entry with a sunset to come.
		two := log.Person(k, k.did, &one)
		log.Entry(fx.Sign(did.KindSunset, ptr("2100-01-01T00:00:00Z"), nil, nil))
		fa.serve(slices.Clone(log.Lines))
		a.sync()
		assert.Equal(t, int64(4), a.m.Applied())

		honest := slices.Clip(log.Lines)
		refused := func(r *mirrored, f *feed, bad did.Line, want error) {
			t.Helper()
			f.serve([]did.Line{honest[3], bad})
			_, err := r.m.SyncPage(ctx)
			var h *mirror.Halt
			require.ErrorAs(t, err, &h)
			assert.Contains(t, h.Reason, want.Error())
			seq, err := a.st.HeadSeq(ctx)
			require.NoError(t, err)
			assert.Equal(t, int64(4), seq, "nothing is stored")
		}
		next := log.Person(k, k.did, &two)

		// b is sent a record from before the entry, but after the last one b saw.
		early := next
		early.CreatedAt = two.CreatedAt
		refused(b, fb, storetest.Seal(t, fx.Receipt, did.Line{Op: &early}), did.ErrCreatedAtOrder)
		// c is sent one that hides the entry.
		hiding := next
		hiding.PQSunset = nil
		refused(c, fc, storetest.Seal(t, fx.Receipt, did.Line{Op: &hiding}), did.ErrReceipt)

		// A replica needs nothing from before the store's last record.
		d := newMirror(t, newFeed(t, []did.Line{honest[3], {Op: &next}}).srv.URL, open())
		d.sync()
		assert.Equal(t, int64(5), d.m.Applied())

		// The upstream of a has not come that far. That is no reset, and says
		// nothing about what the store holds.
		a.clock.add(4 * time.Second)
		caughtUp, err := a.m.SyncPage(ctx)
		require.ErrorContains(t, err, "below the store's 5")
		assert.False(t, caughtUp)
		assert.Nil(t, a.m.Halted())
		a.clock.add(2 * time.Second)
		assert.True(t, a.m.Stale())
		fa.serve(append(honest, did.Line{Op: &next}))
		a.sync()
		assert.Equal(t, int64(5), a.m.Applied())
		assert.Nil(t, a.m.Halted())

		// But it did show that much now.
		fa.serve(honest)
		_, err = a.m.SyncPage(ctx)
		require.ErrorContains(t, err, "below the 5 that it has shown")
	})
}

// hookedStore lets something happen to the store before a call of this replica.
type hookedStore struct {
	store.Store
	before map[string]func() // by the method's name, called once
}

func (s *hookedStore) hit(method string) {
	if do := s.before[method]; do != nil {
		delete(s.before, method)
		do()
	}
}

func (s *hookedStore) HeadSeq(ctx context.Context) (int64, error) {
	s.hit("HeadSeq")
	return s.Store.HeadSeq(ctx)
}

func (s *hookedStore) Registry(ctx context.Context) (*did.RegistryState, error) {
	s.hit("Registry")
	return s.Store.Registry(ctx)
}

func (s *hookedStore) Exists(ctx context.Context, d string) (bool, error) {
	s.hit("Exists")
	return s.Store.Exists(ctx, d)
}

func (s *hookedStore) GetLatest(ctx context.Context, d string) (*store.OperationRecord, error) {
	s.hit("GetLatest")
	return s.Store.GetLatest(ctx, d)
}

// Between two reads of one replica the other applies the same record and the ones
// after it. The record then does not follow the DID's head any more, which looks
// like a forgery. The replica goes on from the store and is not halted.
func TestLosingAReplicaRaceIsNoHalt(t *testing.T) {
	eachMirrorStore(t, func(t *testing.T, open func() store.Store) {
		h := newHonest(t)
		f := newFeed(t, h.Lines[:2])
		winner := newMirror(t, f.srv.URL, open())
		raced := &hookedStore{Store: open()}
		loser := newMirror(t, f.srv.URL, raced)
		loser.sync()

		f.serve(h.Lines)
		raced.before = map[string]func(){"GetLatest": winner.sync}
		caughtUp, err := loser.m.SyncPage(context.Background())
		require.NoError(t, err)
		assert.False(t, caughtUp, "the page was out of date")
		assert.Empty(t, raced.before, "there was a race")
		assert.Nil(t, loser.m.Halted())
		assert.Equal(t, int64(8), loser.m.Applied())
		f.serve(h.Lines)
		loser.sync()
		assert.Equal(t, []string{"7"}, f.afters)
		assert.False(t, loser.m.Stale())
	})
}
