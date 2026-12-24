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
	if st == nil {
		st = mirrorStore(t)
	}
	clk := newClock()
	m := mirror.New(st, mirror.Options{
		Network: did.NetworkProd, RootPins: storetest.New(t).Pins,
		Upstream: upstream, PageSize: 100, PollInterval: 10 * time.Millisecond, MaxLag: 5 * time.Second, Now: clk.now,
	}, zerolog.Nop())
	require.NoError(t, m.Init(context.Background()))
	app := server.New(&config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 3}, st, zerolog.Nop(), server.WithMirror(m))
	return &mirrored{t: t, m: m, app: app, st: st, clock: clk}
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
	resp, err := mi.app.Test(req, -1)
	require.NoError(mi.t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(mi.t, err)
	return reply{resp.StatusCode, resp.Header, string(raw)}
}

func (mi *mirrored) get(path string) reply { return mi.do(http.MethodGet, path, nil) }

// getWith is a GET carrying cacheControl as its Cache-Control header.
func (mi *mirrored) getWith(path, cacheControl string) reply {
	mi.t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Cache-Control", cacheControl)
	resp, err := mi.app.Test(req, -1)
	require.NoError(mi.t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(mi.t, err)
	return reply{resp.StatusCode, resp.Header, string(raw)}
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

// A second mirror can follow the first.
func TestMirrorsChain(t *testing.T) {
	c := newCentral(t)
	dids := story(t, c)
	first := newMirror(t, c.srv.URL, nil)
	first.sync()
	firstSrv := httptest.NewServer(adaptor.FiberApp(first.app))
	t.Cleanup(firstSrv.Close)

	second := newMirror(t, firstSrv.URL, nil)
	second.sync()
	assert.Equal(t, first.m.Applied(), second.m.Applied())
	want, got := c.get("/"+dids[1]+"/control"), second.get("/"+dids[1]+"/control")
	assert.Equal(t, want.body, got.body)
	assert.Empty(t, got.header.Get(mirror.SourceHeader))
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

// Read-your-writes: a DID the central registry accepted after the mirror's
// last poll still resolves through the mirror.
func TestMirrorAsksTheCentralRegistryAboutADIDItDoesNotHold(t *testing.T) {
	c := newCentral(t)
	story(t, c)
	mi := newMirror(t, c.srv.URL, nil)
	mi.sync()

	gen, fresh := personGenesis(t, newKey(t))
	c.submit(fresh, gen)
	for _, route := range readRoutes {
		want, got := c.get("/"+fresh+route), mi.get("/"+fresh+route)
		assert.Equal(t, http.StatusOK, got.status, route)
		assert.Equal(t, want.body, got.body, route)
		assert.Equal(t, "upstream", got.header.Get(mirror.SourceHeader), route)
	}

	// A DID neither holds is a 404 from either.
	got := mi.get("/did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa")
	assert.Equal(t, http.StatusNotFound, got.status)

	// Within the lag bound, an unreachable central registry leaves the local
	// answers standing: what the mirror holds, and its 404.
	c.srv.Close()
	assert.Equal(t, http.StatusOK, mi.get("/"+story2DID(t, mi)).status)
	got = mi.get("/" + fresh)
	assert.Equal(t, http.StatusNotFound, got.status)
	assert.Empty(t, got.header.Get(mirror.SourceHeader))
}

// Read-your-writes for an update: a read that asks for the latest
// (Cache-Control: no-cache) goes to the central registry even while the
// mirror is fresh and holds the DID, so it sees an update the mirror has not
// polled yet. Without it the mirror answers from its own copy.
func TestMirrorAsksTheCentralRegistryWhenAReadAsksForTheLatest(t *testing.T) {
	c := newCentral(t)
	story(t, c)
	k := newKey(t)
	gen, p := personGenesis(t, k)
	head := c.submit(p, gen)
	mi := newMirror(t, c.srv.URL, nil)
	mi.sync()
	before := mi.get("/" + p).body

	c.submit(p, personUpdate(t, k, k, head, "at://updated"))
	require.False(t, mi.m.Stale())

	got := mi.get("/" + p)
	assert.Equal(t, before, got.body, "a plain read is answered from the mirror's copy")
	assert.Empty(t, got.header.Get(mirror.SourceHeader))

	for _, cc := range []string{"no-cache", "max-age=0, No-Cache"} {
		for _, route := range readRoutes {
			want, got := c.get("/"+p+route), mi.getWith("/"+p+route, cc)
			assert.Equal(t, http.StatusOK, got.status, "%q %s", cc, route)
			assert.Equal(t, want.body, got.body, "%q %s", cc, route)
			assert.Equal(t, "upstream", got.header.Get(mirror.SourceHeader), "%q %s", cc, route)
		}
	}
	assert.Contains(t, mi.getWith("/"+p, "no-cache").body, "at://updated")

	// Other directives leave the mirror answering from its copy.
	got = mi.getWith("/"+p, "max-age=0")
	assert.Equal(t, before, got.body)
	assert.Empty(t, got.header.Get(mirror.SourceHeader))

	// A read that asks for the latest is refused when the central registry
	// does not answer; a plain one is still served.
	c.srv.Close()
	got = mi.getWith("/"+p, "no-cache")
	assert.Equal(t, http.StatusServiceUnavailable, got.status)
	assert.Contains(t, got.body, "central registry did not answer")
	assert.Equal(t, http.StatusOK, mi.get("/"+p).status)
}

// A read asking for the latest passes the ask along a chain of mirrors, so
// it reaches the central registry.
func TestMirrorsChainAReadThatAsksForTheLatest(t *testing.T) {
	c := newCentral(t)
	k := newKey(t)
	gen, p := personGenesis(t, k)
	head := c.submit(p, gen)
	first := newMirror(t, c.srv.URL, nil)
	first.sync()
	firstSrv := httptest.NewServer(adaptor.FiberApp(first.app))
	t.Cleanup(firstSrv.Close)
	second := newMirror(t, firstSrv.URL, nil)
	second.sync()

	c.submit(p, personUpdate(t, k, k, head, "at://updated"))
	got := second.getWith("/"+p, "no-cache")
	assert.Equal(t, http.StatusOK, got.status)
	assert.Equal(t, c.get("/"+p).body, got.body)
}

// story2DID is any DID the mirror holds.
func story2DID(t *testing.T, mi *mirrored) string {
	t.Helper()
	lines, err := mi.st.Export(context.Background(), 1, 1)
	require.NoError(t, err)
	require.NotEmpty(t, lines)
	return lines[0].Op.DID
}

// Past the lag bound every read goes to the central registry, and is refused
// when the central registry does not answer.
func TestStaleMirrorReadsTheCentralRegistryOrRefuses(t *testing.T) {
	c := newCentral(t)
	dids := story(t, c)
	mi := newMirror(t, c.srv.URL, nil)

	// Before its first catch-up a mirror is stale.
	got := mi.get("/" + dids[0])
	assert.Equal(t, http.StatusOK, got.status)
	assert.Equal(t, "upstream", got.header.Get(mirror.SourceHeader))

	mi.sync()
	got = mi.get("/" + dids[0])
	assert.Empty(t, got.header.Get(mirror.SourceHeader))

	mi.clock.add(5*time.Second + time.Millisecond)
	assert.True(t, mi.m.Stale())
	got = mi.get("/" + dids[1] + "/control")
	assert.Equal(t, http.StatusOK, got.status)
	assert.Equal(t, "upstream", got.header.Get(mirror.SourceHeader))
	assert.Equal(t, c.get("/"+dids[1]+"/control").body, got.body)

	c.srv.Close()
	got = mi.get("/" + dids[1] + "/control")
	assert.Equal(t, http.StatusServiceUnavailable, got.status)
	assert.Contains(t, got.body, "central registry did not answer")
	_, err := mi.m.SyncPage(context.Background())
	assert.Error(t, err, "a sync against a dead upstream fails and is retried")
	assert.Nil(t, mi.m.Halted(), "an unreachable upstream is not a reason to halt")

	// /health reports it.
	h := mi.get("/health")
	var health struct {
		Mode   string        `json:"mode"`
		Mirror mirror.Status `json:"mirror"`
	}
	require.NoError(t, json.Unmarshal([]byte(h.body), &health))
	assert.Equal(t, "mirror", health.Mode)
	assert.True(t, health.Mirror.Stale)
	assert.Equal(t, int64(9), health.Mirror.Seq)
	require.NotNil(t, health.Mirror.LagMs)
	assert.Greater(t, *health.Mirror.LagMs, int64(5000))
}

// ---------------------------------------------------------------- a forged feed

// feed serves an export it was handed, line by line, honoring ?after= and
// recording each request's cursor.
type feed struct {
	mu     sync.Mutex
	lines  []did.Line
	head   int64
	text   map[int64]string // what is sent for a seq instead of its line
	afters []string
	srv    *httptest.Server
}

func newFeed(t *testing.T, lines []did.Line) *feed {
	f := &feed{text: map[int64]string{}}
	f.serve(lines)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.URL.Path != "/export" {
			http.NotFound(w, r)
			return
		}
		after := r.URL.Query().Get("after")
		f.afters = append(f.afters, after)
		var a int64
		_, _ = fmt.Sscan(after, &a)
		w.Header().Set("Content-Type", "application/jsonl")
		w.Header().Set(mirror.SeqHeader, fmt.Sprint(f.head))
		for _, l := range f.lines {
			if l.Seq() <= a {
				continue
			}
			text, ok := f.text[l.Seq()]
			if !ok {
				raw, _ := json.Marshal(l)
				text = string(raw)
			}
			_, _ = io.WriteString(w, text+"\n")
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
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
// seq: nothing after it is applied, and what came before is still served.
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

			got := mi.get("/" + dids[0] + "/log/audit")
			// Never caught up, so reads go to the upstream: the forged feed
			// serves no reads, and the mirror says so rather than guess.
			assert.Equal(t, http.StatusNotFound, got.status)
			mi.clock.add(-time.Hour)
			h2 := mi.get("/health")
			assert.Contains(t, h2.body, `"halted":{"seq":`)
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

	_, err = old.m.SyncPage(ctx)
	require.NoError(t, err, "it goes on from what the other one stored")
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
	assert.Equal(t, "45", f.afters[0], "resumed after the last applied seq")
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
	_, err := moved.m.SyncPage(context.Background())
	var h *mirror.Halt
	require.ErrorAs(t, err, &h)
	assert.Contains(t, h.Reason, "reset")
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
