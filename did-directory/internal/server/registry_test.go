package server

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/handlers"
	"github.com/DIMO-Network/node-services/did-directory/internal/mirror"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/pqcommit"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/jackc/pgx/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	sunset2029       = "2029-07-01T00:00:00Z"
	sunsetBefore2029 = "2028-12-01T00:00:00Z"
)

// serve is a registry's server over st, with a small export page.
func serve(t *testing.T, st store.Store) *flow {
	return &flow{t: t, app: New(&config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 3}, st, zerolog.Nop())}
}

// raw is a GET whose body is not decoded.
func (f *flow) raw(path string) (int, http.Header, string) {
	f.t.Helper()
	resp, err := f.app.Test(httptest.NewRequest(http.MethodGet, path, nil), 5000)
	require.NoError(f.t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(f.t, err)
	return resp.StatusCode, resp.Header, string(body)
}

// exported pages through /export from the start and returns the text of each
// line.
func (f *flow) exported() []string {
	f.t.Helper()
	var lines []string
	for after := int64(0); ; {
		status, header, body := f.raw("/export?after=" + strconv.FormatInt(after, 10))
		require.Equal(f.t, http.StatusOK, status, body)
		require.Equal(f.t, "application/jsonl", header.Get("Content-Type"))
		if body == "" {
			require.Equal(f.t, strconv.FormatInt(after, 10), header.Get(handlers.SeqHeader))
			return lines
		}
		page := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
		require.LessOrEqual(f.t, len(page), 3)
		lines = append(lines, page...)
		after = decodeLine(f.t, page[len(page)-1]).Seq()
	}
}

// decodeLine reads a line as strictly as every verifier does.
func decodeLine(t *testing.T, text string) did.Line {
	t.Helper()
	line, err := did.DecodeLine([]byte(text))
	require.NoError(t, err, text)
	return line
}

// accept submits op, signed by key, and returns its DID and CID. d is "" for a
// genesis.
func (f *flow) accept(key didkey.Signer, d string, op *did.Operation) (string, string) {
	f.t.Helper()
	optest.Sign(f.t, key, op)
	if d == "" {
		var err error
		d, err = did.DeriveFromGenesis(op)
		require.NoError(f.t, err)
	}
	status, out := f.submit(d, op)
	require.Equal(f.t, http.StatusOK, status, out)
	return d, out["cid"].(string)
}

// person is the state of an uncontrolled DID, to follow prev ("" for a genesis).
func person(rotation, prev string, commits ...string) *did.Operation {
	op := &did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{rotation}, VerificationMethods: map[string]string{"signing": rotation},
		AlsoKnownAs: []string{}, Services: map[string]did.Service{}, PQCommits: commits}
	if prev != "" {
		op.Prev = &prev
	}
	return op
}

func commitTo(t *testing.T, didKey string) string {
	t.Helper()
	salt, err := pqcommit.NewSalt()
	require.NoError(t, err)
	c, err := pqcommit.Commit(didKey, salt)
	require.NoError(t, err)
	return c
}

func applyEntry(t *testing.T, st store.Store, e did.SignedEntry) *store.EntryRecord {
	t.Helper()
	rec, err := st.ApplyEntry(context.Background(), e, false)
	require.NoError(t, err)
	return rec
}

// wholeLife writes a log with every kind of record a reader of it has to get
// right: operations before, under and after a sunset, signed by old keys and
// new ones, with text that JSON encoders write in different ways, and a receipt
// key that another replaces. It returns the DIDs, and a server over the log.
func wholeLife(t *testing.T, fx *storetest.Fixture, st store.Store) (*flow, []string) {
	t.Helper()
	f := serve(t, st)
	key, dk := f.key()
	pq, pqDK := optest.NewPQSigner(t)

	odd := person(dk, "")
	odd.AlsoKnownAs = []string{"at://<a>&b", "é \u2028 \x00 \"\\/"}
	odd.Services["s"] = did.Service{Type: "T", Endpoint: "https://node.test/?a=1&b=<2>"}
	alice, head := f.accept(key, "", odd)
	_, head = f.accept(key, alice, person(dk, head, commitTo(t, pqDK)))
	car, _ := f.accept(key, "", &did.Operation{Type: did.OpTypeCreate, RotationKeys: []string{dk}, ControlCommitment: ptr(f.commitment(alice, 0))})
	applyEntry(t, st, fx.Sign(did.KindSunset, ptr(sunset2029), nil, nil))
	locked, lockedHead := f.accept(pq, "", person(pqDK, ""))
	applyEntry(t, st, fx.Sign(did.KindReceiptKey, nil, ptr(fx.Receipt2.DIDKey()), nil))
	f.accept(key, alice, person(dk, head))

	last, err := st.HeadSeq(context.Background())
	require.NoError(t, err)
	opts := fx.Options()
	opts.ReceiptKey = fx.Receipt2
	st = fx.Reopen(t, st, opts)
	f = serve(t, st)
	applyEntry(t, st, fx.Sign(did.KindReceiptKey, nil, ptr(fx.Receipt.DIDKey()), &last))
	applyEntry(t, st, fx.Sign(did.KindSunset, ptr(time.Now().UTC().Format("2006-01-02T15:04:05Z")), nil, nil))
	f.accept(pq, locked, person(pqDK, lockedHead))
	return f, []string{alice, car, locked}
}

// Whoever has the pinned root keys and the lines of /export needs nothing else:
// each receipt is by a key that an earlier line put in force, and covers the
// sunset that an earlier line set.
func TestExportLinesVerifyFromTheLogAlone(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		f, _ := wholeLife(t, fx, st)
		var lines []did.Line
		for _, text := range f.exported() {
			lines = append(lines, decodeLine(t, text))
		}
		require.Len(t, lines, 11)

		// The pins as an operator is given them, and no other part of fx.
		setting, err := json.Marshal(fx.Pins)
		require.NoError(t, err)
		pins, err := did.ParseRootPins(setting)
		require.NoError(t, err)
		reader := storetest.Fixture{Pins: pins}
		state, keys := reader.Verify(t, lines)

		assert.Equal(t, int64(5), state.N())
		assert.Equal(t, []int64{1, 1, 1, 1, 1, 1, 1, 1, 3, 3, 3}, keys, "the entry that authorized each line's receipt key")
		for _, l := range lines {
			if l.Op != nil {
				cid, err := did.ComputeCID(&l.Op.Operation)
				require.NoError(t, err)
				assert.Equal(t, cid, l.Op.CID, "seq %d", l.Seq())
			}
		}
	})
}

// A DID's audit log is its lines of /export, to the byte.
func TestAuditEntriesAreExportLines(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		f, dids := wholeLife(t, fx, st)
		byDID := map[string][]string{}
		for _, text := range f.exported() {
			if l := decodeLine(t, text); l.Op != nil {
				byDID[l.Op.DID] = append(byDID[l.Op.DID], text)
			}
		}
		require.Len(t, byDID, len(dids))
		for _, d := range dids {
			status, header, body := f.raw("/" + d + "/log/audit")
			require.Equal(t, http.StatusOK, status, body)
			assert.Equal(t, "application/json", header.Get("Content-Type"))
			assert.Equal(t, "["+strings.Join(byDID[d], ",")+"]", body)
			_, err := did.DecodeOpLines([]byte(body))
			assert.NoError(t, err)
		}
	})
}

// GET /registry/entries is the entries' lines of /export, and the only thing
// there is at that path: no request puts an entry in the log.
func TestRegistryEntriesRoute(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		f, _ := wholeLife(t, fx, st)
		var want []string
		for _, text := range f.exported() {
			if decodeLine(t, text).Entry != nil {
				want = append(want, text)
			}
		}
		require.Len(t, want, 5)
		status, header, body := f.raw("/registry/entries")
		require.Equal(t, http.StatusOK, status, body)
		assert.Equal(t, "application/json", header.Get("Content-Type"))
		assert.Equal(t, "["+strings.Join(want, ",")+"]", body)
		_, err := did.DecodeEntryLines([]byte(body))
		assert.NoError(t, err)

		signed, err := json.Marshal(fx.Sign(did.KindSunset, ptr("2026-01-01T00:00:00Z"), nil, nil))
		require.NoError(t, err)
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch} {
			req := httptest.NewRequest(method, "/registry/entries", bytes.NewReader(signed))
			req.Header.Set("Content-Type", "application/json")
			resp, err := f.app.Test(req, 5000)
			require.NoError(t, err)
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode, method)
		}
		entries, err := st.Entries(context.Background())
		require.NoError(t, err)
		assert.Len(t, entries, 5)
	})
}

// /data has the commitments of the head as they are in force, an empty list
// when there are none, and the alg that the head is signed with. Its createdAt
// is the audit log's, on a whole second too, where time.Time leaves the zeros
// out.
func TestDataCarriesPQCommits(t *testing.T) {
	fx := storetest.New(t)
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	opts := fx.Options()
	opts.Now = func() time.Time { return now }
	st, err := store.NewMemoryStore(opts)
	require.NoError(t, err)
	applyEntry(t, st, fx.First)
	f := serve(t, st)

	key, dk := f.key()
	pq, pqDK := optest.NewPQSigner(t)
	commits := []string{commitTo(t, pqDK), commitTo(t, pqDK)}
	if commits[0] > commits[1] {
		commits[0], commits[1] = commits[1], commits[0]
	}
	listed, err := json.Marshal(commits)
	require.NoError(t, err)

	var d, head string
	for _, step := range []struct {
		name           string
		signer         didkey.Signer
		rotation       string
		commits        []string
		pqCommits, alg string // as JSON
	}{
		{"no commitment", key, dk, nil, `[]`, `"ES256"`},
		{"two", key, dk, commits, string(listed), `"ES256"`},
		{"removed by the lock", key, pqDK, nil, `[]`, `"ES256"`},
		{"signed by the new key", pq, pqDK, nil, `[]`, `"ML-DSA-65"`},
	} {
		now = now.Add(time.Second)
		d, head = f.accept(step.signer, d, person(step.rotation, head, step.commits...))
		var data map[string]json.RawMessage
		require.Equal(t, http.StatusOK, f.get("/"+d+"/data", &data), step.name)
		assert.Equal(t, step.pqCommits, string(data["pqCommits"]), step.name)
		assert.Equal(t, step.alg, string(data["alg"]), step.name)
		assert.Equal(t, `"`+head+`"`, string(data["cid"]), step.name)
		assert.Equal(t, `"`+now.Format("2006-01-02T15:04:05")+`.000000Z"`, string(data["createdAt"]), step.name)
	}
}

// A mirror gives up on a line that is longer than its buffer, so the longest
// operation there is must fit, receipt and all.
func TestLineFitsTheMirrorsBuffer(t *testing.T) {
	fx := storetest.New(t)
	st := fx.Memory(t)
	applyEntry(t, st, fx.Sign(did.KindSunset, ptr(sunset2029), nil, nil))
	f := serve(t, st)
	key, dk := f.key()
	size := func(pad int) *did.Operation {
		op := person(dk, "")
		op.AlsoKnownAs = []string{strings.Repeat("a", pad)}
		return optest.Sign(t, key, op)
	}
	raw, err := json.Marshal(size(0))
	require.NoError(t, err)
	op := size(did.MaxOperationBytes - len(raw))
	raw, err = json.Marshal(op)
	require.NoError(t, err)
	require.Len(t, raw, did.MaxOperationBytes)
	f.accept(key, "", op)

	lines := f.exported()
	require.Len(t, lines, 3)
	assert.Greater(t, len(lines[2]), did.MaxOperationBytes)
	assert.Less(t, len(lines[2]), 4*did.MaxOperationBytes+16<<10)

	m, _ := mirrorOf(t, fx, f)
	caughtUp, err := m.SyncPage(context.Background())
	require.NoError(t, err)
	assert.True(t, caughtUp)
	assert.Equal(t, int64(3), m.Applied())
}

// mirrorOf is a mirror of f that holds nothing yet, and its server.
func mirrorOf(t *testing.T, fx *storetest.Fixture, f *flow) (*mirror.Mirror, *flow) {
	t.Helper()
	srv := httptest.NewServer(adaptor.FiberApp(f.app))
	t.Cleanup(srv.Close)
	st, err := store.NewMemoryStore(fx.MirrorOptions())
	require.NoError(t, err)
	m := mirror.New(st, mirror.Options{Network: did.NetworkProd, RootPins: fx.Pins, Upstream: srv.URL, MaxLag: time.Minute}, zerolog.Nop())
	require.NoError(t, m.Init(context.Background()))
	app := New(&config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 3}, st, zerolog.Nop(), WithMirror(m))
	return m, &flow{t: t, app: app}
}

// ---------------------------------------------------------------- health

// probedStore fails the test when a probe reads more than the end of the log.
type probedStore struct {
	store.Store
	t *testing.T
}

func (s probedStore) Entries(context.Context) ([]store.EntryRecord, error) {
	s.t.Error("a probe read every entry")
	return nil, nil
}

func (s probedStore) Export(context.Context, int64, int) ([]did.Line, error) {
	s.t.Error("a probe read the log")
	return nil, nil
}

// health is the answer to a probe, each field as its JSON text. A registry says the
// same on /ready, whatever the status is there (ready).
func (f *flow) health() (int, map[string]string) {
	f.t.Helper()
	var fields map[string]json.RawMessage
	status := f.get("/health", &fields)
	if _, isMirror := fields["mode"]; !isMirror {
		var ready map[string]json.RawMessage
		if got := f.get("/ready", &ready); status == http.StatusOK {
			assert.Equal(f.t, status, got)
		}
		assert.Equal(f.t, fields, ready)
	}
	out := map[string]string{}
	for k, v := range fields {
		out[k] = string(v)
	}
	return status, out
}

// ready checks the status of /ready.
func (f *flow) ready(want int) {
	f.t.Helper()
	var body map[string]any
	assert.Equal(f.t, want, f.get("/ready", &body), body)
}

// takesNoWrites checks a registry that refuses every write for reason: /health says so,
// and it answers every read that it is sent. ready is the status of its /ready. head is
// the head of d, whose key signs.
func (f *flow) takesNoWrites(key didkey.Signer, d, head string, reason error, ready int) {
	f.t.Helper()
	status, got := f.health()
	assert.Equal(f.t, http.StatusServiceUnavailable, status)
	assert.Equal(f.t, map[string]string{"error": `"` + reason.Error() + `"`}, got)
	f.ready(ready)
	for _, path := range []string{"/ping", "/" + d, "/" + d + "/data", "/" + d + "/control", "/" + d + "/log/audit",
		"/export", "/registry/entries"} {
		status, _, body := f.raw(path)
		assert.Equal(f.t, http.StatusOK, status, "%s: %s", path, body)
	}
	status, out := f.submit(d, optest.Sign(f.t, key, person(key.DIDKey(), head)))
	assert.Equal(f.t, http.StatusServiceUnavailable, status)
	assert.Equal(f.t, map[string]any{"error": reason.Error()}, out)
}

// /health says what is in force in the store now, whichever process put it
// there. The sunset is null, and not left out, when there is none.
func TestHealthReportsSunsetAndFreeze(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		other := fx.Reopen(t, st, fx.Options())
		f := serve(t, probedStore{st, t})
		reports := func(seq, sunset, entryN, frozen string) {
			t.Helper()
			status, got := f.health()
			assert.Equal(t, http.StatusOK, status)
			assert.Equal(t, map[string]string{"status": `"ok"`, "network": `"prod"`, "seq": seq,
				"pqSunset": sunset, "entryN": entryN, "classicalFrozen": frozen}, got)
		}
		reports("1", "null", "1", "false")
		applyEntry(t, other, fx.Sign(did.KindSunset, ptr(sunset2029), nil, nil))
		reports("2", `"`+sunset2029+`"`, "2", "false")
		// The reason is for whoever set the freeze, so it is not in the report.
		require.NoError(t, other.SetFreeze(ctx, &store.Freeze{At: time.Now(), Reason: "a forged signature"}))
		reports("2", `"`+sunset2029+`"`, "2", "true")
		applyEntry(t, other, fx.Sign(did.KindSunset, nil, nil, nil))
		reports("3", "null", "3", "true")
		require.NoError(t, other.SetFreeze(ctx, nil))
		reports("3", "null", "3", "false")
	})
}

// A registry that could never write since it started gets no requests, so a rollout
// with wrong settings goes no further and the pods before it stay. It says why. It is in
// service as soon as the store holds what it waits for.
func TestARegistryThatCouldNeverWriteIsNotReady(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		key, dk := optest.NewSigner(t)
		d, head := serve(t, st).accept(key, "", person(dk, ""))
		never := func(f *flow, reason error) {
			t.Helper()
			for range 2 {
				f.takesNoWrites(key, d, head, reason, http.StatusServiceUnavailable)
			}
		}

		// The list of a process that starts before its entries are applied.
		second := fx.Sign(did.KindSunset, ptr(sunset2029), nil, nil)
		opts := fx.Options()
		opts.Required = []did.SignedEntry{fx.First, second}
		waiting := serve(t, fx.Reopen(t, st, opts))
		never(waiting, store.ErrWriteGate)
		applyEntry(t, st, second)
		waiting.ready(http.StatusOK)
		status, got := waiting.health()
		assert.Equal(t, http.StatusOK, status, got)
		_, head = waiting.accept(key, d, person(dk, head))

		opts = fx.Options()
		opts.Required = nil
		never(serve(t, fx.Reopen(t, st, opts)), store.ErrWriteGate)
		opts = fx.Options()
		opts.ReceiptKey = fx.Receipt2
		never(serve(t, fx.Reopen(t, st, opts)), store.ErrReceiptKeyNotInForce)

		// One that is starting while an entry comes that it cannot verify.
		opts = fx.Options()
		opts.Required = []did.SignedEntry{fx.First, second}
		starting := serve(t, fx.Reopen(t, st, opts))
		outOfDate(t, fx, st, sunsetBefore2029)
		never(starting, store.ErrEntriesUnfit)
	})
}

// Once a registry could write, it stays in service when it no longer can: reads need no
// write, and without them every mirror would refuse its own. /health says what is wrong.
// /ready says no only while the store does not answer.
func TestARegistryThatCouldWriteGoesOnServingReads(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		reason error
		breaks func(t *testing.T, fx *storetest.Fixture, st store.Store)
	}{
		"the receipt key is retired": {store.ErrReceiptKeyNotInForce, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
			retireReceipt(t, fx, st)
		}},
		"the entries stop fitting": {store.ErrEntriesUnfit, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
			outOfDate(t, fx, st, sunsetBefore2029)
		}},
		"the write gate closes": {store.ErrWriteGate, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
			if _, ok := st.(*store.PostgresStore); !ok {
				t.Skip("nothing takes an entry out of a store in memory")
			}
			conn, err := pgx.Connect(ctx, fx.DSN)
			require.NoError(t, err)
			defer func() { _ = conn.Close(ctx) }()
			_, err = conn.Exec(ctx, `DELETE FROM registry_entries WHERE n = 2`) // as a restore does
			require.NoError(t, err)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
				second := fx.Sign(did.KindSunset, ptr(sunset2029), nil, nil)
				applyEntry(t, st, second)
				opts := fx.Options()
				opts.Required = []did.SignedEntry{fx.First, second}
				pod := &goneStore{Store: fx.Reopen(t, st, opts)}
				f := serve(t, pod)
				key, dk := f.key()
				d, head := f.accept(key, "", person(dk, ""))
				f.ready(http.StatusOK)

				c.breaks(t, fx, st)
				for range 2 {
					f.takesNoWrites(key, d, head, c.reason, http.StatusOK)
				}
				pod.down.Store(true)
				f.ready(http.StatusServiceUnavailable)
				status, got := f.health()
				assert.Equal(t, http.StatusServiceUnavailable, status)
				assert.Equal(t, `"`+unavailable+`"`, got["error"])
				pod.down.Store(false)
				f.takesNoWrites(key, d, head, c.reason, http.StatusOK)
			})
		})
	}
}

// goneStore is a store that does not answer while down is set.
type goneStore struct {
	store.Store
	down atomic.Bool
}

func (s *goneStore) Ping(ctx context.Context) error {
	if s.down.Load() {
		return io.ErrUnexpectedEOF
	}
	return s.Store.Ping(ctx)
}

// retireReceipt puts the second receipt key in the place of the first, as somebody does
// who retires a key before every pod has left it, or a thief who has one root.
func retireReceipt(t *testing.T, fx *storetest.Fixture, st store.Store) {
	t.Helper()
	applyEntry(t, st, fx.Sign(did.KindReceiptKey, nil, ptr(fx.Receipt2.DIDKey()), nil))
	last, err := st.HeadSeq(context.Background())
	require.NoError(t, err)
	opts := fx.Options()
	opts.ReceiptKey = fx.Receipt2
	applyEntry(t, fx.Reopen(t, st, opts), fx.Sign(did.KindReceiptKey, nil, ptr(fx.Receipt.DIDKey()), &last))
}

// A Service sends requests only to pods that are ready. So a registry that took itself out
// of service because it cannot write would also stop its mirrors: they could not poll it,
// and would refuse every read after MIRROR_MAX_LAG.
func TestAMirrorStaysFreshWhileItsRegistryCannotWrite(t *testing.T) {
	fx := storetest.New(t)
	st := fx.Memory(t)
	registry := serve(t, st)
	key, dk := registry.key()
	d, head := registry.accept(key, "", person(dk, ""))
	// The Service.
	pod := adaptor.FiberApp(registry.app)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probe := httptest.NewRecorder()
		pod(probe, httptest.NewRequest(http.MethodGet, "/ready", nil))
		if probe.Code != http.StatusOK {
			http.Error(w, "no endpoints: "+probe.Body.String(), http.StatusServiceUnavailable)
			return
		}
		pod(w, r)
	}))
	t.Cleanup(service.Close)

	now := time.Now()
	const maxLag = 5 * time.Second
	own, err := store.NewMemoryStore(fx.MirrorOptions())
	require.NoError(t, err)
	m := mirror.New(own, mirror.Options{Network: did.NetworkProd, RootPins: fx.Pins, Upstream: service.URL, MaxLag: maxLag,
		Now: func() time.Time { return now }}, zerolog.Nop())
	require.NoError(t, m.Init(context.Background()))
	reader := &flow{t: t, app: New(&config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 3}, own, zerolog.Nop(), WithMirror(m))}
	fresh := func() {
		t.Helper()
		for caughtUp := false; !caughtUp; {
			var err error
			caughtUp, err = m.SyncPage(context.Background())
			require.NoError(t, err)
		}
		reader.ready(http.StatusOK)
		status, _, body := reader.raw("/" + d)
		assert.Equal(t, http.StatusOK, status, body)
	}
	fresh()

	retireReceipt(t, fx, st)
	registry.takesNoWrites(key, d, head, store.ErrReceiptKeyNotInForce, http.StatusOK)
	for range 3 {
		now = now.Add(maxLag + time.Second)
		reader.ready(http.StatusServiceUnavailable) // it goes by its last poll
		fresh()
	}
	assert.Equal(t, int64(4), m.Applied(), "with the entry that retired the key")
}

// Before entry 1 there is nothing to read, and that is an answer too.
func TestRegistryWithoutEntriesAnswersReads(t *testing.T) {
	st, err := store.NewMemoryStore(storetest.New(t).Options())
	require.NoError(t, err)
	f := serve(t, st)
	status, _ := f.health()
	assert.Equal(t, http.StatusServiceUnavailable, status)
	status, _, body := f.raw("/registry/entries")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "[]", body)
	assert.Empty(t, f.exported())
	status, _, _ = f.raw("/did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa")
	assert.Equal(t, http.StatusNotFound, status)
}

// Every write waits for the seq-order lock. A probe must not: a writer that is
// stuck with it would take every pod out of service, for reads too.
func TestHealthWaitsForNoWriter(t *testing.T) {
	ctx := context.Background()
	fx := storetest.New(t)
	f := serve(t, fx.Postgres(t))
	conn, err := pgx.Connect(ctx, fx.DSN)
	require.NoError(t, err)
	defer func() { _ = conn.Close(ctx) }()
	tx, err := conn.Begin(ctx)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('did-directory:seq-order', 0))`)
	require.NoError(t, err)

	status, got := f.health()
	assert.Equal(t, http.StatusOK, status, got)
	assert.Equal(t, "1", got["entryN"])
	assert.Equal(t, "false", got["classicalFrozen"])
}

// pooledStore is a registry's store on a connection pool. The test says how the
// pool is doing before each probe.
type pooledStore struct {
	store.Store
	saturated bool
	pings     bool // Ping gets a connection, even if nothing else does
	oneTurn   bool // WriteReady gets a connection, and nothing after it does
	// free ends the wait for a connection. nil is no wait.
	free  chan struct{}
	reads atomic.Int64 // calls of WriteReady, the first read of a probe
}

func (s *pooledStore) hasRoom()   { s.saturated, s.free = false, nil }
func (s *pooledStore) getsATurn() { s.saturated, s.free = true, nil }
func (s *pooledStore) noTurn()    { s.saturated, s.free = true, make(chan struct{}) }

// stuck is a pool that is as full, but in which no connection has moved since
// the probe before. That is no proof that the database answers (Busy).
func (s *pooledStore) stuck() { s.saturated, s.free = false, make(chan struct{}) }

func (s *pooledStore) wait(ctx context.Context) error {
	if s.free != nil {
		select {
		case <-s.free:
		case <-ctx.Done():
		}
	}
	return ctx.Err()
}

func (s *pooledStore) Busy() bool { return s.saturated }

func (s *pooledStore) Ping(ctx context.Context) error {
	if s.pings {
		return nil
	}
	return s.wait(ctx)
}

func (s *pooledStore) Registry(ctx context.Context) (*did.RegistryState, error) {
	if s.oneTurn {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return s.Store.Registry(ctx)
}

func (s *pooledStore) WriteReady(ctx context.Context) error {
	s.reads.Add(1)
	if err := s.wait(ctx); err != nil {
		return err
	}
	return s.Store.WriteReady(ctx)
}

// prober probes a registry's /health without a connection, so that it can run in
// a synctest bubble: time passes there only while every probe waits.
type prober struct {
	t      *testing.T
	st     *pooledStore
	h      *health
	app    *fiber.App
	logged bytes.Buffer
}

func newProber(t *testing.T, st store.Store) *prober {
	p := &prober{t: t, st: &pooledStore{Store: st}, app: fiber.New(fiber.Config{DisableStartupMessage: true})}
	p.h = newHealth(p.st, did.NetworkProd, nil, zerolog.New(&p.logged))
	return p
}

// request is what app.AcquireCtx makes of a request that nobody sent.
func request[T any](acquire func(*T) *fiber.Ctx) *fiber.Ctx { return acquire(new(T)) }

// probe is a request whose caller hangs up when ctx ends.
func (p *prober) probe(ctx context.Context) (int, map[string]string) {
	c := request(p.app.AcquireCtx)
	defer p.app.ReleaseCtx(c)
	c.SetUserContext(ctx)
	assert.NoError(p.t, p.h.handle(c))
	var fields map[string]json.RawMessage
	assert.NoError(p.t, json.Unmarshal(c.Response().Body(), &fields))
	out := map[string]string{}
	for k, v := range fields {
		out[k] = string(v)
	}
	return c.Response().StatusCode(), out
}

func (p *prober) refuses(reason string) {
	p.t.Helper()
	status, got := p.probe(context.Background())
	assert.Equal(p.t, http.StatusServiceUnavailable, status)
	assert.Equal(p.t, map[string]string{"error": `"` + reason + `"`}, got)
}

// ready checks the status of /ready.
func (p *prober) ready(want int) {
	p.t.Helper()
	c := request(p.app.AcquireCtx)
	defer p.app.ReleaseCtx(c)
	assert.NoError(p.t, p.h.handleReady(c))
	assert.Equal(p.t, want, c.Response().StatusCode(), string(c.Response().Body()))
}

// reports checks a 200 of a saturated registry, which leaves the seq out.
func (p *prober) reports(sunset, entryN, frozen string) {
	p.t.Helper()
	status, got := p.probe(context.Background())
	assert.Equal(p.t, http.StatusOK, status)
	assert.Equal(p.t, map[string]string{"status": `"ok"`, "network": `"prod"`,
		"pqSunset": sunset, "entryN": entryN, "classicalFrozen": frozen}, got)
}

func (p *prober) reportsUnknown() {
	p.t.Helper()
	status, got := p.probe(context.Background())
	assert.Equal(p.t, http.StatusOK, status)
	assert.Equal(p.t, map[string]string{"status": `"ok"`, "network": `"prod"`, "pqSunset": `"unknown"`}, got)
}

// The reasons to answer 503 that /health has of its own.
const (
	notRead     = "the registry's entries have not been read yet"
	unfit       = "the stored registry entries do not fit this process's settings"
	unavailable = "store unavailable"
)

// A probe that gets no connection in time knows what the last read said of the
// write gate, and no more. Of a gate that was closed, or that nobody read yet, /health
// says so again. Load alone is no 503: the probe then says that it does not know the
// sunset, never that there is none.
func TestHealthOfABusyRegistry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fx := storetest.New(t)
		st := fx.Memory(t)
		second := fx.Sign(did.KindSunset, ptr(sunset2029), nil, nil)
		opts := fx.Options()
		opts.Required = []did.SignedEntry{fx.First, second}
		p := newProber(t, fx.Reopen(t, st, opts))

		p.st.noTurn()
		start := time.Now()
		p.refuses(notRead)
		assert.Less(t, time.Since(start), time.Second, "kubelet waits a second")
		p.refuses(notRead)

		p.st.getsATurn()
		p.refuses(store.ErrWriteGate.Error())
		applyEntry(t, st, second)
		p.st.noTurn()
		p.refuses(store.ErrWriteGate.Error())
		p.refuses(store.ErrWriteGate.Error())

		p.st.getsATurn()
		p.reports(`"`+sunset2029+`"`, "2", "false")
		p.st.noTurn()
		p.reportsUnknown()
		p.reportsUnknown()
	})
}

// Load is no proof that a registry can write. One whose first probes meet a full pool is
// not ready until a read says so. After that a full pool takes it out of service no more
// than a closed gate does.
func TestReadyOfABusyRegistry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fx := storetest.New(t)
		st := fx.Memory(t)
		p := newProber(t, st)
		for range 2 {
			p.st.noTurn()
			p.ready(http.StatusServiceUnavailable)
		}
		p.st.stuck()
		p.ready(http.StatusServiceUnavailable)

		p.st.getsATurn()
		p.ready(http.StatusOK)
		p.st.noTurn()
		p.ready(http.StatusOK)
		p.st.getsATurn()
		retireReceipt(t, fx, st)
		p.logged.Reset()
		p.ready(http.StatusOK)
		p.refuses(store.ErrReceiptKeyNotInForce.Error())
		assert.Equal(t, 1, strings.Count(p.logged.String(), "\n"), p.logged.String())
		assert.Contains(t, p.logged.String(), `"level":"error"`, "nobody sees a pod go out of service")
		assert.Contains(t, p.logged.String(), "takes no writes, and goes on serving reads")
		p.st.noTurn()
		p.ready(http.StatusOK)
		p.refuses(store.ErrReceiptKeyNotInForce.Error())
		p.st.stuck()
		p.ready(http.StatusServiceUnavailable)
		p.refuses(unavailable)
	})
}

// The gate is open as soon as the store says so, even when the probe that asked
// gets no turn for the rest of its reads.
func TestHealthOpensTheGateAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		fx := storetest.New(t)
		st := fx.Memory(t)
		second := fx.Sign(did.KindSunset, ptr(sunset2029), nil, nil)
		opts := fx.Options()
		opts.Required = []did.SignedEntry{fx.First, second}
		p := newProber(t, fx.Reopen(t, st, opts))
		p.st.getsATurn()
		p.refuses(store.ErrWriteGate.Error())
		applyEntry(t, st, second)
		p.st.oneTurn = true
		p.reportsUnknown()
		p.st.noTurn()
		p.reportsUnknown()
	})
}

// faultyStore panics, as a programming mistake makes it.
type faultyStore struct {
	store.Store
	on bool
}

func (s *faultyStore) WriteReady(ctx context.Context) error {
	if s.on {
		panic("a mistake")
	}
	return s.Store.WriteReady(ctx)
}

// A probe that panics answers every request that shares it with a 503. The stack
// is for the log and not for whoever probes, and it is there once.
func TestHealthHidesAPanic(t *testing.T) {
	st := &faultyStore{Store: storetest.Memory(t), on: true}
	p := newProber(t, st)
	for range 3 {
		p.refuses("the health check failed")
	}
	assert.Equal(t, 1, strings.Count(p.logged.String(), "\n"), p.logged.String())
	assert.Contains(t, p.logged.String(), `"level":"error"`)
	assert.Contains(t, p.logged.String(), `"panic":"a mistake"`)
	assert.Contains(t, p.logged.String(), "registry_test.go", "the stack")
	st.on = false
	status, got := p.probe(context.Background())
	assert.Equal(t, http.StatusOK, status, got)
}

// A probe that found no database says nothing about the gate. The next one, which
// finds the pool saturated and working, must not repeat its answer: a registry
// under load would stay out of service until the load ends.
func TestHealthForgetsAnOutage(t *testing.T) {
	for name, pings := range map[string]bool{"at the ping": false, "at the reads after it": true} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newProber(t, storetest.Memory(t))
				p.st.pings = pings
				p.st.stuck()
				p.refuses(unavailable)
				p.st.noTurn()
				p.refuses(notRead)

				p.st.getsATurn()
				p.reports("null", "1", "false")
				p.st.stuck()
				p.refuses(unavailable)
				p.st.noTurn()
				p.reportsUnknown()
			})
		})
	}
}

// Every change of the answer is in the log, once.
func TestHealthLogsEachChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newProber(t, storetest.Memory(t))
		for _, step := range []struct {
			pool func()
			want string
		}{
			{p.st.hasRoom, ""},
			{p.st.noTurn, "sunset is not known"},
			{p.st.getsATurn, "health check: ready"},
			{p.st.noTurn, "sunset is not known"},
			{p.st.stuck, unavailable},
			{p.st.noTurn, "sunset is not known"},
			{p.st.hasRoom, "health check: ready"},
		} {
			step.pool()
			p.logged.Reset()
			for range 3 {
				p.probe(context.Background())
			}
			if step.want == "" {
				assert.Empty(t, p.logged.String())
				continue
			}
			assert.Equal(t, 1, strings.Count(p.logged.String(), "\n"), p.logged.String())
			assert.Contains(t, p.logged.String(), step.want)
		}
	})
}

// Anyone may probe, as often as they like. Probes that overlap wait for one
// connection between them, and get its answer even if the caller that came first
// is gone. The next probe reads again.
func TestOverlappingProbesShareOneRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := storetest.Memory(t)
		p := newProber(t, st)
		p.st.noTurn()
		first, hangUp := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		for i := range 5 {
			ctx := context.Background()
			if i == 0 {
				ctx = first
			}
			wg.Go(func() {
				status, got := p.probe(ctx)
				assert.Equal(t, http.StatusOK, status, got)
				assert.Equal(t, "false", got["classicalFrozen"], got)
			})
			synctest.Wait()
		}
		assert.Equal(t, int64(1), p.st.reads.Load())
		hangUp()
		synctest.Wait()
		close(p.st.free)
		wg.Wait()
		assert.Equal(t, int64(1), p.st.reads.Load())

		require.NoError(t, st.SetFreeze(context.Background(), &store.Freeze{At: time.Now()}))
		p.st.getsATurn()
		p.reports("null", "1", "true")
		assert.Equal(t, int64(2), p.st.reads.Load())
	})
}

// outOfDate stores the next entry, a sunset, signed by a root that fx does not pin. A
// process with fx's pins that has st open cannot verify it. It returns the store of one
// that can.
func outOfDate(t *testing.T, fx *storetest.Fixture, st store.Store, sunset string) store.Store {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	root, err := didkey.NewMLDSASigner(key)
	require.NoError(t, err)
	opts := fx.Options()
	opts.RootPins = append(slices.Clone(fx.Pins), did.RootPin{Key: root.DIDKey(), FromN: 2})
	upToDate := fx.Reopen(t, st, opts)
	applyEntry(t, upToDate, fx.Sign(did.KindSunset, &sunset, nil, nil, root))
	return upToDate
}

// A process whose root keys are out of date cannot read the registry's entries.
// The database is fine, so the answer does not blame it. What does not fit is in
// the log.
func TestHealthNamesEntriesThatDoNotFit(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		p := newProber(t, st)
		p.st.getsATurn()
		p.reports("null", "1", "false")
		outOfDate(t, fx, st, sunset2029)
		p.refuses(unfit)
		assert.Contains(t, p.logged.String(), "stored registry entry 2")
		assert.Contains(t, p.logged.String(), "root keys")

		// It is a verdict on this process, so a probe without a turn repeats it.
		p.st.noTurn()
		p.refuses(unfit)
	})
}

// Such a process takes no writes. That is no fault of the operation, nor a failure of
// which nobody knows what it left behind: nothing is stored, and the same operation is
// good for a process that is up to date. The answer says as much as /health does, and
// no more.
func TestWritesWhileTheEntriesDoNotFit(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		var logged bytes.Buffer
		f := &flow{t: t, app: New(&config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 3}, st, zerolog.New(&logged))}
		key, dk := f.key()
		alice, first := f.accept(key, "", person(dk, ""))
		_, head := f.accept(key, alice, person(dk, first))
		outOfDate(t, fx, st, sunset2029)
		before, err := st.HeadSeq(context.Background())
		require.NoError(t, err)
		_, health := f.health()

		update := optest.Sign(t, key, person(dk, head))
		genesis := optest.Sign(t, key, person(dk, "", commitTo(t, fx.Receipt2.DIDKey())))
		bob, err := did.DeriveFromGenesis(genesis)
		require.NoError(t, err)
		for d, op := range map[string]*did.Operation{alice: update, bob: genesis} {
			logged.Reset()
			body, err := json.Marshal(op)
			require.NoError(t, err)
			resp, err := f.app.Test(httptest.NewRequest(http.MethodPost, "/"+d, bytes.NewReader(body)), -1)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			answer, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
			assert.JSONEq(t, `{"error":`+health["error"]+`}`, string(answer))
			assert.Equal(t, `"`+unfit+`"`, health["error"])
			assert.Equal(t, "5", resp.Header.Get("Retry-After"))
			assert.Contains(t, logged.String(), `"level":"error"`)
			assert.Contains(t, logged.String(), "stored registry entry 2")
		}
		after, err := st.HeadSeq(context.Background())
		require.NoError(t, err)
		assert.Equal(t, before, after, "nothing was stored")

		// An operation that another process has stored, and that something on the way sent
		// to this one as well, is not told that it was not.
		for prev, text := range map[string]string{"": "DID already exists", first: "prev CID does not match current head"} {
			status, answer := f.submit(alice, optest.Sign(t, key, person(dk, prev)))
			assert.Equal(t, http.StatusConflict, status)
			assert.Equal(t, map[string]any{"error": text, "expected": head}, answer)
		}
	})
}

// Such a 503 is about one process. If something on the way sent an operation twice, the
// first one can be waiting for its DID in a process that is up to date, and is stored after
// the answer to the second. So no client may take a 503 for a no.
func TestA503OfOneProcessIsNoAnswerForAnother(t *testing.T) {
	ctx := context.Background()
	fx := storetest.New(t)
	old := fx.Postgres(t)
	stale := serve(t, old)
	key, dk := stale.key()
	alice, head := stale.accept(key, "", person(dk, ""))
	upToDate := serve(t, outOfDate(t, fx, old, sunset2029))

	conn, err := pgx.Connect(ctx, fx.DSN)
	require.NoError(t, err)
	defer func() { _ = conn.Close(ctx) }()
	before, err := conn.Begin(ctx) // another write to the DID
	require.NoError(t, err)
	defer func() { _ = before.Rollback(ctx) }()
	_, err = before.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, alice)
	require.NoError(t, err)

	op := optest.Sign(t, key, person(dk, head))
	first := make(chan int)
	go func() {
		defer close(first)
		status, _ := upToDate.submit(alice, op)
		first <- status
	}()
	require.Eventually(t, func() bool {
		var waits bool
		err := conn.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks w JOIN pg_locks h USING (locktype, database, classid, objid, objsubid)
			WHERE w.locktype = 'advisory' AND NOT w.granted AND h.granted AND h.pid = pg_backend_pid())`).Scan(&waits)
		return assert.NoError(t, err) && waits
	}, 5*time.Second, 5*time.Millisecond)

	status, out := stale.submit(alice, op)
	assert.Equal(t, http.StatusServiceUnavailable, status)
	assert.Equal(t, map[string]any{"error": unfit}, out)
	require.NoError(t, before.Rollback(ctx))
	assert.Equal(t, http.StatusOK, <-first, "and it is stored")
}

// failingStore cannot read what it says about the registry's state.
type failingStore struct {
	store.Store
	ready, registry, freeze error
	busy                    bool
}

func (s failingStore) Busy() bool { return s.busy }

func (s failingStore) WriteReady(context.Context) error { return s.ready }
func (s failingStore) Registry(ctx context.Context) (*did.RegistryState, error) {
	if s.registry != nil {
		return nil, s.registry
	}
	return s.Store.Registry(ctx)
}
func (s failingStore) Freeze(context.Context) (*store.Freeze, error) { return nil, s.freeze }

// No report is better than one that says there is no sunset or no freeze when
// that could not be read. What went wrong is in the log, once.
func TestHealthNeverGuesses(t *testing.T) {
	down := io.ErrUnexpectedEOF
	for name, s := range map[string]failingStore{
		"the gate":                    {ready: down},
		"the sunset":                  {registry: down},
		"the freeze":                  {freeze: down},
		"the freeze, while it's busy": {freeze: down, busy: true},
	} {
		t.Run(name, func(t *testing.T) {
			s.Store = storetest.Memory(t)
			var logged bytes.Buffer
			f := &flow{t: t, app: New(&config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 3}, s, zerolog.New(&logged))}
			for range 2 {
				status, got := f.health()
				assert.Equal(t, http.StatusServiceUnavailable, status)
				assert.Equal(t, map[string]string{"error": `"store unavailable"`}, got)
			}
			assert.Equal(t, 1, strings.Count(logged.String(), down.Error()), logged.String())
		})
	}
}

// A mirror has no receipt key and no list of entries, so a registry's reasons to
// be out of service are none of its own. It passes on the sunset, at the same
// place in the report, from the moment it holds everything the registry holds. It
// cannot see a freeze.
func TestMirrorHealthReportsSunset(t *testing.T) {
	fx := storetest.New(t)
	st := fx.Memory(t)
	m, f := mirrorOf(t, fx, serve(t, st))
	reports := func(sunset string) {
		t.Helper()
		status, got := f.health()
		assert.Equal(t, http.StatusOK, status)
		assert.Equal(t, `"mirror"`, got["mode"])
		assert.Equal(t, sunset, got["pqSunset"])
		for _, field := range []string{"entryN", "classicalFrozen"} {
			assert.NotContains(t, got, field)
		}
	}
	reports(`"unknown"`)
	sync := func() {
		t.Helper()
		caughtUp, err := m.SyncPage(context.Background())
		require.NoError(t, err)
		require.True(t, caughtUp)
	}
	sync()
	reports("null")
	applyEntry(t, st, fx.Sign(did.KindSunset, ptr(sunset2029), nil, nil))
	sync()
	reports(`"` + sunset2029 + `"`)
}
