package mirror_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/mirror"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/server"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------- fixtures

// central is a central registry served over HTTP, with a small export page
// so a mirror has to page.
type central struct {
	t   *testing.T
	srv *httptest.Server
}

func newCentral(t *testing.T) *central { return newCentralOn(t, storetest.Memory(t)) }

// newCentralOn serves a central registry over st, so a test can put in it
// what an older registry accepted.
func newCentralOn(t *testing.T, st store.Store) *central {
	t.Helper()
	app := server.New(&config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 3}, st, zerolog.Nop())
	srv := httptest.NewServer(adaptor.FiberApp(app))
	t.Cleanup(srv.Close)
	return &central{t: t, srv: srv}
}

func (c *central) submit(didStr string, op *did.Operation) string {
	c.t.Helper()
	body, err := json.Marshal(op)
	require.NoError(c.t, err)
	resp, err := http.Post(c.srv.URL+"/"+didStr, "application/json", bytes.NewReader(body))
	require.NoError(c.t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	require.Equal(c.t, http.StatusOK, resp.StatusCode, string(raw))
	var out struct {
		CID string `json:"cid"`
	}
	require.NoError(c.t, json.Unmarshal(raw, &out))
	return out.CID
}

type reply struct {
	status int
	header http.Header
	body   string
}

func (c *central) get(path string) reply {
	c.t.Helper()
	resp, err := http.Get(c.srv.URL + path)
	require.NoError(c.t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(c.t, err)
	return reply{resp.StatusCode, resp.Header, string(raw)}
}

// clock is a settable clock for the mirror.
type clock struct{ ns atomic.Int64 }

func newClock() *clock          { c := &clock{}; c.ns.Store(time.Now().UnixNano()); return c }
func (c *clock) now() time.Time { return time.Unix(0, c.ns.Load()) }
func (c *clock) add(d time.Duration) {
	c.ns.Add(int64(d))
}

// mirrored is a mirror of upstream with its own store and HTTP app.
type mirrored struct {
	t     *testing.T
	m     *mirror.Mirror
	app   *fiber.App
	st    store.Store
	clock *clock

	clients atomic.Int64
}

// mirrorStore is the empty store of a mirror, which has no receipt key.
func mirrorStore(t *testing.T) *store.MemoryStore {
	t.Helper()
	st, err := store.NewMemoryStore(storetest.New(t).MirrorOptions())
	require.NoError(t, err)
	return st
}

// newMirror mirrors upstream into st (a fresh memory store when nil), with
// mirror.New's own HTTP client.
func newMirror(t *testing.T, upstream string, st store.Store) *mirrored {
	t.Helper()
	return newMirrorWith(t, st, mirror.Options{Upstream: upstream}, zerolog.Nop())
}

// newMirrorWith is newMirror with what opts sets.
func newMirrorWith(t *testing.T, st store.Store, opts mirror.Options, log zerolog.Logger) *mirrored {
	t.Helper()
	if st == nil {
		st = mirrorStore(t)
	}
	clk := newClock()
	opts.Network = did.NetworkProd
	if opts.PollInterval == 0 {
		opts.PollInterval = 10 * time.Millisecond
	}
	if opts.MaxLag == 0 {
		opts.MaxLag = 5 * time.Second
	}
	if opts.Now == nil {
		opts.Now = clk.now
	}
	if opts.RootPins == nil {
		opts.RootPins = storetest.New(t).Pins
	}
	m := mirror.New(st, opts, log)
	require.NoError(t, m.Init(context.Background()))
	// The peer of an app.Test is a proxy here, which names the client.
	app := server.New(&config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 3,
		TrustedProxyPrefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/32")}}, st, zerolog.Nop(), server.WithMirror(m))
	return &mirrored{t: t, m: m, app: app, st: st, clock: clk}
}

// test sends r. Each request is another client's, so that what one client may do is
// no part of a test that is not about it.
func (mi *mirrored) test(r *http.Request) reply {
	mi.t.Helper()
	n := mi.clients.Add(1)
	r.Header.Set("X-Forwarded-For", fmt.Sprintf("198.18.%d.%d", n>>8, n&0xff))
	resp, err := mi.app.Test(r, -1)
	require.NoError(mi.t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(mi.t, err)
	return reply{resp.StatusCode, resp.Header, string(raw)}
}

// sync pages until caught up.
func (mi *mirrored) sync() {
	mi.t.Helper()
	for range 100 {
		caughtUp, err := mi.m.SyncPage(context.Background())
		require.NoError(mi.t, err)
		if caughtUp {
			return
		}
	}
	mi.t.Fatal("mirror never caught up")
}

func (mi *mirrored) do(method, path string, body io.Reader) reply {
	mi.t.Helper()
	req := httptest.NewRequest(method, path, body)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return mi.test(req)
}

func (mi *mirrored) get(path string) reply { return mi.do(http.MethodGet, path, nil) }

// getWith is a GET carrying cacheControl as its Cache-Control header.
func (mi *mirrored) getWith(path, cacheControl string) reply {
	mi.t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Cache-Control", cacheControl)
	return mi.test(req)
}

// ---------------------------------------------------------------- operations

type key struct {
	didkey.Signer
	did string
}

func newKey(t *testing.T) key {
	t.Helper()
	s, dk := optest.NewSigner(t)
	return key{s, dk}
}

func sign(t *testing.T, k key, op *did.Operation) *did.Operation {
	t.Helper()
	return optest.Sign(t, k.Signer, op)
}

func commitment(t *testing.T, controller string, era uint64) *string {
	t.Helper()
	salt, err := control.NewSalt()
	require.NoError(t, err)
	c, err := control.Commit(control.Opening{Controller: controller, Era: era, Salt: salt})
	require.NoError(t, err)
	return &c
}

func ptr[T any](v T) *T { return &v }

func personGenesis(t *testing.T, k key) (*did.Operation, string) {
	t.Helper()
	op := sign(t, k, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{k.did},
		VerificationMethods: map[string]string{"signing": k.did},
		AlsoKnownAs:         []string{}, Services: map[string]did.Service{},
	})
	d, err := did.DeriveFromGenesis(op)
	require.NoError(t, err)
	return op, d
}

func personUpdate(t *testing.T, signer, next key, prev string, aka ...string) *did.Operation {
	t.Helper()
	if aka == nil {
		aka = []string{}
	}
	return sign(t, signer, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{next.did},
		VerificationMethods: map[string]string{"signing": next.did},
		AlsoKnownAs:         aka, Services: map[string]did.Service{}, Prev: &prev,
	})
}

// story writes, through the central registry: a person who updates and
// rotates, a car that is sold and then revokes a compromised window, and a
// DID that is deactivated. It returns every DID.
func story(t *testing.T, c *central) []string {
	t.Helper()
	k1, k2 := newKey(t), newKey(t)
	gen, person := personGenesis(t, k1)
	head := c.submit(person, gen)
	head = c.submit(person, personUpdate(t, k1, k1, head, "at://alice"))
	c.submit(person, personUpdate(t, k1, k2, head, "at://alice"))

	custody, buyer, rotated := newKey(t), newKey(t), newKey(t)
	carGen := sign(t, custody, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{custody.did},
		AlsoKnownAs: []string{}, Services: map[string]did.Service{},
		ControlCommitment: commitment(t, "did:dimo:avis", 0),
	})
	car, err := did.DeriveFromGenesis(carGen)
	require.NoError(t, err)
	head = c.submit(car, carGen)
	soldAt := time.Now().UTC().Truncate(time.Second)
	head = c.submit(car, sign(t, custody, &did.Operation{
		Type: did.OpTypeTransfer, RotationKeys: []string{buyer.did},
		ControlCommitment: commitment(t, "did:dimo:buyer", 1),
		EffectiveAt:       ptr(soldAt.Format(time.RFC3339)), Prev: &head,
	}))
	c.submit(car, sign(t, buyer, &did.Operation{
		Type: did.OpTypeRevokeSince, RotationKeys: []string{rotated.did},
		ControlCommitment: commitment(t, "did:dimo:buyer", 2),
		RevokeSince:       ptr(soldAt.Format(time.RFC3339)),
		EffectiveAt:       ptr(soldAt.Add(time.Second).Format(time.RFC3339)), Prev: &head,
	}))

	k3 := newKey(t)
	gen3, gone := personGenesis(t, k3)
	head = c.submit(gone, gen3)
	c.submit(gone, sign(t, k3, &did.Operation{Type: did.OpTypeTombstone, Prev: &head}))

	return []string{person, car, gone}
}

var readRoutes = []string{"", "/data", "/control", "/log/audit"}

// ---------------------------------------------------------------- tests

// A mirror fed by a central registry serves the same bytes on every read
// route and on /export, from its own store.
func TestMirrorServesTheCentralRegistrysReads(t *testing.T) {
	c := newCentral(t)
	dids := story(t, c)
	mi := newMirror(t, c.srv.URL, nil)
	mi.sync()

	assert.Equal(t, int64(9), mi.m.Applied(), "registry entry 1 and eight operations")
	assert.False(t, mi.m.Stale())
	for _, d := range dids {
		for _, route := range readRoutes {
			want, got := c.get("/"+d+route), mi.get("/"+d+route)
			assert.Equal(t, want.status, got.status, "%s%s", d, route)
			assert.Equal(t, want.body, got.body, "%s%s", d, route)
			assert.Empty(t, got.header.Get(mirror.SourceHeader), "%s%s was served by the mirror itself", d, route)
			assert.Equal(t, "9", got.header.Get(mirror.SeqHeader))
		}
	}
	for _, after := range []string{"0", "4", "7"} {
		want, got := c.get("/export?after="+after), mi.get("/export?after="+after)
		assert.Equal(t, want.body, got.body, "/export?after=%s", after)
		assert.Equal(t, want.header.Get(mirror.SeqHeader), got.header.Get(mirror.SeqHeader))
	}
	want, got := c.get("/registry/entries"), mi.get("/registry/entries")
	assert.Equal(t, http.StatusOK, got.status)
	assert.Equal(t, want.body, got.body)
	assert.Empty(t, got.header.Get(mirror.SourceHeader))
	assert.Equal(t, "9", got.header.Get(mirror.SeqHeader))
}

// The mirror refuses writes and names the central registry; a browser
// preflight is answered, never redirected.
func TestMirrorRefusesWrites(t *testing.T) {
	c := newCentral(t)
	mi := newMirror(t, c.srv.URL, nil)
	gen, d := personGenesis(t, newKey(t))
	body, err := json.Marshal(gen)
	require.NoError(t, err)

	got := mi.do(http.MethodPost, "/"+d, bytes.NewReader(body))
	assert.Equal(t, http.StatusMethodNotAllowed, got.status)
	assert.Contains(t, got.body, c.srv.URL)
	assert.Equal(t, "GET, HEAD, OPTIONS", got.header.Get("Allow"))
	assert.Equal(t, http.StatusNotFound, c.get("/"+d).status, "nothing was written anywhere")

	req := httptest.NewRequest(http.MethodOptions, "/"+d, nil)
	req.Header.Set("Origin", "https://app.example")
	req.Header.Set("Access-Control-Request-Method", "POST")
	resp, err := mi.app.Test(req, -1)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
	assert.Empty(t, resp.Header.Get("Location"))
}

// ---------------------------------------------------------------- a forged feed

// feed is an upstream that serves the records it was handed, whatever they are,
// on the three routes that a mirror asks.
type feed struct {
	mu     sync.Mutex
	lines  []did.Line
	head   int64
	text   map[int64]string // what is sent for a seq instead of its line
	afters []string         // the cursor of each request for the export
	asked  []string         // the path of each other request, and " no-cache" if it had that
	// answer, if it is set and returns true, has answered a request in the
	// feed's place.
	answer func(w http.ResponseWriter, r *http.Request) bool
	srv    *httptest.Server
}

func newFeed(t *testing.T, lines []did.Line) *feed {
	f := &feed{text: map[int64]string{}}
	f.serve(lines)
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *feed) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	answer := f.answer
	if r.URL.Path == "/export" {
		f.afters = append(f.afters, r.URL.Query().Get("after"))
	} else {
		f.asked = append(f.asked, strings.TrimSpace(r.URL.Path+" "+r.Header.Get("Cache-Control")))
	}
	f.mu.Unlock()
	if answer != nil && answer(w, r) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	texts := func(of func(did.Line) bool) []string {
		var out []string
		for _, l := range f.lines {
			if !of(l) {
				continue
			}
			text, ok := f.text[l.Seq()]
			if !ok {
				raw, _ := json.Marshal(l)
				text = string(raw)
			}
			out = append(out, text)
		}
		return out
	}
	if r.URL.Path == "/export" {
		var after int64
		_, _ = fmt.Sscan(r.URL.Query().Get("after"), &after)
		w.Header().Set("Content-Type", "application/jsonl")
		w.Header().Set(mirror.SeqHeader, fmt.Sprint(f.head))
		for _, text := range texts(func(l did.Line) bool { return l.Seq() > after }) {
			_, _ = io.WriteString(w, text+"\n")
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	list := texts(func(l did.Line) bool { return l.Op != nil && r.URL.Path == "/"+l.Op.DID+"/log/audit" })
	if r.URL.Path == "/registry/entries" {
		list = texts(func(l did.Line) bool { return l.Entry != nil })
	} else if len(list) == 0 {
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"DID not found"}`)
		return
	}
	_, _ = io.WriteString(w, "["+strings.Join(list, ",")+"]")
}

// answers sets f.answer.
func (f *feed) answers(answer func(w http.ResponseWriter, r *http.Request) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer = answer
}

// requests returns what was asked since the last call, but for the export.
func (f *feed) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	asked := f.asked
	f.asked = nil
	return asked
}

// serve makes lines the feed's log.
func (f *feed) serve(lines []did.Line) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lines, f.head, f.afters = lines, 0, nil
	for _, l := range lines {
		f.head = max(f.head, l.Seq())
	}
}

// exportOf reads a central registry's whole export.
func exportOf(t *testing.T, c *central) []did.Line {
	t.Helper()
	var out []did.Line
	after := int64(0)
	for {
		r := c.get(fmt.Sprintf("/export?after=%d", after))
		lines := strings.Split(strings.TrimSpace(r.body), "\n")
		if r.body == "" || len(lines) == 0 || lines[0] == "" {
			return out
		}
		for _, l := range lines {
			line, err := did.DecodeLine([]byte(l))
			require.NoError(t, err)
			out = append(out, line)
			after = line.Seq()
		}
	}
}

// Any operation that fails the registry's checks stops the mirror at that
// seq: nothing after it is applied.
func TestMirrorHaltsOnAnOperationThatFailsVerification(t *testing.T) {
	c := newCentral(t)
	dids := story(t, c)
	clean := exportOf(t, c)
	require.Len(t, clean, 9)

	for name, tamper := range map[string]func(r *did.OpLine){
		"an unsigned change": func(r *did.OpLine) { r.Operation.AlsoKnownAs = []string{"at://mallory"} },
		"a CID that is not the operation's": func(r *did.OpLine) {
			r.CID = "bafyreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"
		},
		"a re-signed rotation by a stranger": func(r *did.OpLine) {
			stranger := newKey(t)
			r.Operation = *personUpdate(t, stranger, stranger, *r.Operation.Prev, "at://alice")
		},
		"a seq that goes backwards": func(r *did.OpLine) { r.Seq = 1 },
		"a receipt for another time": func(r *did.OpLine) {
			at, err := did.ParseCreatedAt(r.CreatedAt)
			require.NoError(t, err)
			r.CreatedAt = did.FormatCreatedAt(at.Add(time.Microsecond))
		},
	} {
		t.Run(name, func(t *testing.T) {
			lines := slices.Clone(clean)
			// Seq 4: the person's rotation from k1 to k2.
			rotation := *lines[3].Op
			require.Equal(t, dids[0], rotation.DID)
			tamper(&rotation)
			lines[3].Op = &rotation
			f := newFeed(t, lines)
			mi := newMirror(t, f.srv.URL, nil)

			_, err := mi.m.SyncPage(context.Background())
			var h *mirror.Halt
			require.ErrorAs(t, err, &h)
			assert.Equal(t, mi.m.Halted(), h)
			assert.Equal(t, int64(3), mi.m.Applied(), "seqs 1 to 3 applied, nothing from 4 on")
			_, err = mi.m.SyncPage(context.Background())
			assert.ErrorAs(t, err, &h, "a halted mirror stays halted")

			// It never caught up, so it serves nothing, not even what it applied.
			got := mi.get("/" + dids[0] + "/log/audit")
			assert.Equal(t, http.StatusServiceUnavailable, got.status)
			assert.Contains(t, mi.get("/health").body, `"halted":{"seq":`)
		})
	}
}

// A field this mirror does not know stops it: dropping the field would serve
// something other than what the owner signed. So does the first entry of another
// network's registry.
func TestMirrorHaltsOnAnUnknownFieldAndAnotherNetwork(t *testing.T) {
	c := newCentral(t)
	story(t, c)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := c.get(r.URL.String()).body
		// The third line is an update.
		lines := strings.SplitAfter(body, "\n")
		if len(lines) > 2 {
			lines[2] = strings.Replace(lines[2], `"prev":`, `"pqcommitments":[],"prev":`, 1)
		}
		w.Header().Set("Content-Type", "application/jsonl")
		_, _ = io.WriteString(w, strings.Join(lines, ""))
	}))
	t.Cleanup(srv.Close)

	mi := newMirror(t, srv.URL, nil)
	_, err := mi.m.SyncPage(context.Background())
	var h *mirror.Halt
	require.ErrorAs(t, err, &h)
	assert.Equal(t, int64(3), h.Seq)
	assert.Contains(t, h.Reason, "pqcommitments")
	assert.Equal(t, int64(2), mi.m.Applied())

	opts := storetest.New(t).MirrorOptions()
	opts.Network = "const1"
	st, err := store.NewMemoryStore(opts)
	require.NoError(t, err)
	other := mirror.New(st, mirror.Options{Network: "const1", RootPins: opts.RootPins, Upstream: c.srv.URL, MaxLag: time.Second}, zerolog.Nop())
	_, err = other.SyncPage(context.Background())
	require.ErrorAs(t, err, &h)
	assert.Equal(t, int64(1), h.Seq)
	assert.Contains(t, h.Reason, did.ErrRegistryEntry.Error()+": it is for the network")
}

// Two mirrors share a store. One was started before the pins of a new root were
// shipped, and the other has stored an entry that the root signed. What the old
// one lacks is a pin. It must not halt over the record it happens to hold next:
// it goes on trying, and falls behind, until it is started with the pins.
func TestMirrorWithOldPinsDoesNotHalt(t *testing.T) {
	ctx := context.Background()
	rootKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	root, err := didkey.NewMLDSASigner(rootKey)
	require.NoError(t, err)
	fx := storetest.New(t)
	newPins := append(slices.Clone(fx.Pins), did.RootPin{Key: root.DIDKey(), FromN: 2})
	central, err := fx.Memory(t).Reopen(store.Options{Network: did.NetworkProd, RootPins: newPins, ReceiptKey: fx.Receipt, Required: []did.SignedEntry{fx.First}})
	require.NoError(t, err)
	c := newCentralOn(t, central)
	_, err = central.ApplyEntry(ctx, fx.Sign(did.KindSunset, ptr("2100-01-01T00:00:00Z"), nil, nil, root), false)
	require.NoError(t, err)
	gen, d := personGenesis(t, newKey(t))
	c.submit(d, gen)

	shared := mirrorStore(t)
	old := newMirror(t, c.srv.URL, shared)
	opts := fx.MirrorOptions()
	opts.RootPins = newPins
	withPins, err := shared.Reopen(opts)
	require.NoError(t, err)
	current := newMirror(t, c.srv.URL, withPins)
	current.sync()
	assert.Equal(t, int64(3), current.m.Applied())

	for range 2 {
		_, err = old.m.SyncPage(ctx)
		require.ErrorIs(t, err, store.ErrEntriesUnfit)
		require.ErrorContains(t, err, "stored registry entry 2")
		assert.Nil(t, old.m.Halted())
		assert.True(t, old.m.Stale(), "it holds an entry that it cannot verify")
	}
	restarted := newMirror(t, c.srv.URL, withPins)
	restarted.sync()
	assert.Equal(t, int64(3), restarted.m.Applied())
}

// Seqs may skip (the central registry's sequence has gaps), and a restarted
// mirror resumes after the last seq it applied.
func TestMirrorFollowsGapsAndResumes(t *testing.T) {
	c := newCentral(t)
	dids := story(t, c)
	lines := exportOf(t, c)
	for i, l := range lines {
		lines[i] = resealed(t, l, int64(10+7*i))
	}
	f := newFeed(t, lines[:6])
	st := mirrorStore(t)
	mi := newMirror(t, f.srv.URL, st)
	mi.sync()
	assert.Equal(t, int64(45), mi.m.Applied())

	// Restart on the same store, with the rest of the feed.
	f.serve(lines)
	again := newMirror(t, f.srv.URL, st)
	again.sync()
	assert.Equal(t, "44", f.afters[0], "resumed with the last applied seq")
	assert.Equal(t, int64(66), again.m.Applied())
	// The audit log has the feed's seqs and receipts.
	want, err := json.Marshal([]*did.OpLine{lines[7].Op, lines[8].Op})
	require.NoError(t, err)
	assert.Equal(t, dids[2], lines[7].Op.DID)
	assert.Equal(t, string(want), again.get("/"+dids[2]+"/log/audit").body)
}

// resealed is l as the registry would have written it at seq.
func resealed(t *testing.T, l did.Line, seq int64) did.Line {
	t.Helper()
	if l.Entry != nil {
		e := *l.Entry
		e.Seq, l.Entry = seq, &e
	} else {
		op := *l.Op
		op.Seq, l.Op = seq, &op
	}
	return storetest.Seal(t, storetest.New(t).Receipt, l)
}

// A reset upstream (const1 is rebuilt from scratch now and then) holds less
// than the mirror applied from it: the mirror halts instead of mixing two
// registries.
func TestMirrorHaltsWhenTheUpstreamWasReset(t *testing.T) {
	c := newCentral(t)
	story(t, c)
	mi := newMirror(t, c.srv.URL, nil)
	mi.sync()

	fresh := newCentral(t)
	gen, d := personGenesis(t, newKey(t))
	fresh.submit(d, gen)
	moved := newMirror(t, fresh.srv.URL, mi.st)
	_, err := moved.page()
	require.ErrorContains(t, err, "below the 9 that it has shown")
	assert.Nil(t, moved.m.Halted())
	moved.clock.add(5 * time.Second)
	moved.halts(2, "was reset")
}

// The mirror holds a transfer to the clock skew of the time the central
// registry accepted it, not of the time it replays it.
func TestMirrorReplaysTimeBoundOperationsAtTheirAcceptanceTime(t *testing.T) {
	// The central registry of three days ago.
	then := time.Now().Add(-72 * time.Hour)
	fx := storetest.New(t)
	opts := fx.Options()
	opts.Now = func() time.Time { return then }
	st, err := store.NewMemoryStore(opts)
	require.NoError(t, err)
	_, err = st.ApplyEntry(context.Background(), fx.First, false)
	require.NoError(t, err)
	c := newCentralOn(t, st)

	custody, buyer := newKey(t), newKey(t)
	gen := sign(t, custody, &did.Operation{
		Type: did.OpTypeCreate, RotationKeys: []string{custody.did},
		AlsoKnownAs: []string{}, Services: map[string]did.Service{},
		ControlCommitment: commitment(t, "did:dimo:avis", 0),
	})
	car, err := did.DeriveFromGenesis(gen)
	require.NoError(t, err)
	head := c.submit(car, gen)
	c.submit(car, sign(t, custody, &did.Operation{
		Type: did.OpTypeTransfer, RotationKeys: []string{buyer.did},
		ControlCommitment: commitment(t, "did:dimo:buyer", 1),
		EffectiveAt:       ptr(then.UTC().Format(time.RFC3339)), Prev: &head,
	}))

	mi := newMirror(t, c.srv.URL, nil)
	mi.sync()
	assert.Nil(t, mi.m.Halted())
	assert.Equal(t, int64(3), mi.m.Applied())
}

// An operation the central registry accepted before the app profile rules
// existed replays: the rules apply when the directory accepts a new
// operation, never to stored history, or every new mirror would halt on it
// for good. The registry still refuses the same operation as a submission.
func TestMirrorReplaysAnOperationFromBeforeTheAppProfileRules(t *testing.T) {
	ctx := context.Background()
	st := storetest.Memory(t)
	c := newCentralOn(t, st)
	before := story(t, c)

	var preRule []string
	for _, services := range []map[string]did.Service{
		{"dimo_app": {Type: "Other", Endpoint: "Fleet"}},
		{
			"dimo_app":        {Type: "DimoApp", Endpoint: "Fleet"},
			"dimo_redirect_1": {Type: "DimoRedirectUri", Endpoint: "http://example.com/cb"},
		},
	} {
		k := newKey(t)
		op := sign(t, k, &did.Operation{
			Type: did.OpTypeCreate, RotationKeys: []string{k.did},
			VerificationMethods: map[string]string{"signing": k.did},
			AlsoKnownAs:         []string{}, Services: services,
		})
		d, err := did.DeriveFromGenesis(op)
		require.NoError(t, err)

		body, err := json.Marshal(op)
		require.NoError(t, err)
		resp, err := http.Post(c.srv.URL+"/"+d, "application/json", bytes.NewReader(body))
		require.NoError(t, err)
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, "a new submission is refused: %s", raw)

		// What a registry from before the rules accepted and stored.
		cid, err := did.ComputeCID(op)
		require.NoError(t, err)
		_, err = st.AppendAfter(ctx, store.AppendRequest{DID: d, CID: cid, Op: op, Class: did.SignerClassical})
		require.NoError(t, err)
		preRule = append(preRule, d)
	}
	// History goes on after them.
	k := newKey(t)
	after, d := personGenesis(t, k)
	c.submit(d, after)

	mi := newMirror(t, c.srv.URL, nil)
	mi.sync()
	assert.Nil(t, mi.m.Halted())
	head, err := st.HeadSeq(ctx)
	require.NoError(t, err)
	assert.Equal(t, head, mi.m.Applied(), "everything replayed")
	for _, d := range append(append(before, preRule...), d) {
		assert.Equal(t, c.get("/"+d+"/log/audit").body, mi.get("/"+d+"/log/audit").body, d)
	}
	assert.Contains(t, mi.get("/"+preRule[0]).body, `"type":"Other"`, "served as stored; readers check the profile")
}

// Run keeps the mirror caught up on its own.
func TestRunFollowsTheCentralRegistry(t *testing.T) {
	c := newCentral(t)
	story(t, c)
	m := mirror.New(mirrorStore(t), mirror.Options{Network: did.NetworkProd, RootPins: storetest.New(t).Pins, Upstream: c.srv.URL, PollInterval: 10 * time.Millisecond, MaxLag: time.Second}, zerolog.Nop())
	require.NoError(t, m.Init(context.Background()))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)

	require.Eventually(t, func() bool { return m.Applied() == 9 && !m.Stale() }, 5*time.Second, 10*time.Millisecond)
	gen, d := personGenesis(t, newKey(t))
	c.submit(d, gen)
	require.Eventually(t, func() bool { return m.Applied() == 10 }, 5*time.Second, 10*time.Millisecond)
}

// A line much longer than the largest the registry can emit is read by the
// export scanner. Operations are embedded in a line as JSON objects, so a line
// is the operation's own encoding (at most did.MaxOperationBytes) plus a few
// short fields; this test uses 4x that as a deliberately generous margin.
func TestScannerAcceptsMaxOperationLine(t *testing.T) {
	// seq 0 makes the mirror stop at that line, after it was read whole.
	line := `{"seq":0,"pad":"` + strings.Repeat(`\"`, (4*did.MaxOperationBytes)/2-10) + `"}`
	require.GreaterOrEqual(t, len(line), 4*did.MaxOperationBytes-16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/jsonl")
		_, _ = io.WriteString(w, line+"\n")
	}))
	t.Cleanup(srv.Close)

	mi := newMirror(t, srv.URL, nil)
	_, err := mi.m.SyncPage(context.Background())
	require.Error(t, err)
	assert.NotErrorIs(t, err, bufio.ErrTooLong)
	assert.Contains(t, err.Error(), "carries no seq")
}
