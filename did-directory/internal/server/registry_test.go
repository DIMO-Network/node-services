package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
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

const sunset2029 = "2029-07-01T00:00:00Z"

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
	m := mirror.New(st, mirror.Options{Network: did.NetworkProd, Upstream: srv.URL, MaxLag: time.Minute}, zerolog.Nop())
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

// health is the answer to a probe, each field as its JSON text.
func (f *flow) health() (int, map[string]string) {
	f.t.Helper()
	var fields map[string]json.RawMessage
	status := f.get("/health", &fields)
	out := map[string]string{}
	for k, v := range fields {
		out[k] = string(v)
	}
	return status, out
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

// A registry that may not write is out of service, and says why. It still
// answers every read it is sent, and it is back as soon as the store holds what
// it waits for.
func TestHealthFailsWhileTheWriteGateIsClosed(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		key, dk := optest.NewSigner(t)
		d, head := serve(t, st).accept(key, "", person(dk, ""))
		closed := func(f *flow, reason error) {
			t.Helper()
			status, got := f.health()
			assert.Equal(t, http.StatusServiceUnavailable, status)
			assert.Equal(t, map[string]string{"error": `"` + reason.Error() + `"`}, got)
			for _, path := range []string{"/ping", "/" + d, "/" + d + "/data", "/" + d + "/control", "/" + d + "/log/audit",
				"/export", "/registry/entries"} {
				status, _, body := f.raw(path)
				assert.Equal(t, http.StatusOK, status, "%s: %s", path, body)
			}
			status, out := f.submit(d, optest.Sign(t, key, person(dk, head)))
			assert.Equal(t, http.StatusServiceUnavailable, status)
			assert.Equal(t, map[string]any{"error": reason.Error()}, out)
		}

		// The list of a process that starts before its entries are applied.
		second := fx.Sign(did.KindSunset, ptr(sunset2029), nil, nil)
		opts := fx.Options()
		opts.Required = []did.SignedEntry{fx.First, second}
		waiting := serve(t, fx.Reopen(t, st, opts))
		closed(waiting, store.ErrWriteGate)
		applyEntry(t, st, second)
		status, got := waiting.health()
		assert.Equal(t, http.StatusOK, status, got)
		_, head = waiting.accept(key, d, person(dk, head))

		opts = fx.Options()
		opts.Required = nil
		closed(serve(t, fx.Reopen(t, st, opts)), store.ErrWriteGate)
		opts = fx.Options()
		opts.ReceiptKey = fx.Receipt2
		closed(serve(t, fx.Reopen(t, st, opts)), store.ErrReceiptKeyNotInForce)
	})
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

// queuedStore is a store whose pool is saturated. While it waits, no query gets
// a connection before its caller gives up.
type queuedStore struct {
	store.Store
	waits *bool
}

func (s queuedStore) Busy() bool                 { return true }
func (s queuedStore) Ping(context.Context) error { panic("a busy store is not pinged") }

func (s queuedStore) queue(ctx context.Context) error {
	if !*s.waits {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (s queuedStore) WriteReady(ctx context.Context) error {
	if err := s.queue(ctx); err != nil {
		return err
	}
	return s.Store.WriteReady(ctx)
}

// Load alone takes no registry out of service. A probe that gets no connection
// in time says that it does not know the sunset, never that there is none, and
// it does not put a registry back whose gate was closed.
func TestHealthOfABusyRegistry(t *testing.T) {
	fx := storetest.New(t)
	st := fx.Memory(t)
	second := fx.Sign(did.KindSunset, ptr(sunset2029), nil, nil)
	applyEntry(t, st, second)

	assert.Less(t, busyTimeout, time.Second, "kubelet waits a second")
	waits := false
	probe := func(st store.Store) *flow {
		h := newHealth(queuedStore{st, &waits}, did.NetworkProd, nil, zerolog.Nop())
		h.busyTimeout = 20 * time.Millisecond
		app := fiber.New(fiber.Config{DisableStartupMessage: true})
		app.Get("/health", h.handle)
		return &flow{t: t, app: app}
	}

	f := probe(st)
	status, got := f.health()
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, `"`+sunset2029+`"`, got["pqSunset"], "it got its turn")

	waits = true
	start := time.Now()
	status, got = f.health()
	assert.Less(t, time.Since(start), probeTimeout)
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, map[string]string{"status": `"ok"`, "network": `"prod"`, "pqSunset": `"unknown"`}, got)

	opts := fx.Options()
	opts.Required = nil
	f = probe(fx.Reopen(t, st, opts))
	for _, waits = range []bool{false, true, false} {
		status, got = f.health()
		assert.Equal(t, http.StatusServiceUnavailable, status)
		assert.Equal(t, map[string]string{"error": `"` + store.ErrWriteGate.Error() + `"`}, got)
	}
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
// be out of service are none of its own. What its store holds may be behind, so
// it does not pass that on as what is in force.
func TestMirrorHealthClaimsNoSunset(t *testing.T) {
	fx := storetest.New(t)
	_, f := mirrorOf(t, fx, serve(t, fx.Memory(t)))
	status, got := f.health()
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, `"mirror"`, got["mode"])
	for _, field := range []string{"pqSunset", "entryN", "classicalFrozen"} {
		assert.NotContains(t, got, field)
	}
}
