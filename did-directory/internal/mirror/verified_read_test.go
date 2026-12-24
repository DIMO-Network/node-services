package mirror_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/gofiber/fiber/v2/middleware/adaptor"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const nobody = "did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa"

// ahead is a registry's log and a mirror that holds only the start of it. The
// mirror does not poll until a test says so.
type ahead struct {
	*mirrored
	t    *testing.T
	fx   *storetest.Fixture
	log  *storetest.Log
	feed *feed
}

// newAhead syncs a mirror with what log holds now.
func newAhead(t *testing.T, fx *storetest.Fixture, log *storetest.Log) *ahead {
	t.Helper()
	f := newFeed(t, slices.Clone(log.Lines))
	a := &ahead{mirrored: newMirror(t, f.srv.URL, nil), t: t, fx: fx, log: log, feed: f}
	a.sync()
	return a
}

// publish makes the log as it is now the upstream's.
func (a *ahead) publish() { a.feed.serve(slices.Clone(a.log.Lines)) }

// refused checks that a mirror answers 503 with a reason of its own.
func (mi *mirrored) refused(path, cacheControl, reason string, msg ...any) reply {
	mi.t.Helper()
	got := mi.getWith(path, cacheControl)
	assert.Equal(mi.t, http.StatusServiceUnavailable, got.status, msg...)
	var body map[string]string
	if assert.NoError(mi.t, json.Unmarshal([]byte(got.body), &body), got.body) {
		assert.Len(mi.t, body, 1, msg...)
		assert.Contains(mi.t, body["error"], reason, msg...)
	}
	assert.Empty(mi.t, got.header.Get(mirror.SourceHeader), msg...)
	return got
}

// Why a mirror refuses a read.
const (
	behind     = "behind the central registry"
	notPinned  = "root keys are pinned to"
	unverified = "could not verify"
	busy       = "too many reads"
)

// ---------------------------------------------------------------- stale

// A mirror that cannot vouch for what it holds serves nothing: not what it holds,
// not what the upstream would say, and not to another mirror. It does not even
// ask.
func TestStaleMirrorAnswers503AndForwardsNothing(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, hourAgo())
	held := person(t, log).DID
	fresh := func(t *testing.T) (*mirrored, *feed) {
		f := newFeed(t, slices.Clone(log.Lines))
		mi := newMirror(t, f.srv.URL, nil)
		mi.sync()
		require.Equal(t, http.StatusOK, mi.get("/"+held).status)
		require.Equal(t, http.StatusOK, mi.get("/export").status)
		return mi, f
	}
	for name, tc := range map[string]struct {
		begin  func(t *testing.T) (*mirrored, *feed)
		reason string
	}{
		"never caught up": {func(t *testing.T) (*mirrored, *feed) {
			f := newFeed(t, log.Lines)
			return newMirror(t, f.srv.URL, nil), f
		}, behind},
		"stale": {func(t *testing.T) (*mirrored, *feed) {
			mi, f := fresh(t)
			mi.clock.add(5 * time.Second)
			require.Equal(t, http.StatusOK, mi.get("/"+held).status, "at the bound")
			mi.clock.add(time.Millisecond)
			return mi, f
		}, behind},
		"halted": {func(t *testing.T) (*mirrored, *feed) {
			mi, f := fresh(t)
			bad := *log.Lines[1].Op
			bad.Seq = 3
			f.serve(append(slices.Clip(log.Lines), did.Line{Op: &bad}))
			_, err := mi.m.SyncPage(context.Background())
			require.ErrorContains(t, err, did.ErrCreatedAtOrder.Error())
			mi.clock.add(time.Minute)
			return mi, f
		}, behind},
		"its pins not reached": {func(t *testing.T) (*mirrored, *feed) {
			f := newFeed(t, log.Lines)
			mi := newPinned(t, f, pinnedTo(fx.Pins, 3, "x"))
			mi.sync()
			return mi, f
		}, notPinned},
	} {
		t.Run(name, func(t *testing.T) {
			mi, f := tc.begin(t)
			f.requests()
			exports := len(f.afters)
			paths := []string{"/registry/entries", "/export", "/did:dimo:odd"}
			for _, d := range []string{held, nobody} {
				for _, route := range readRoutes {
					paths = append(paths, "/"+d+route)
				}
			}
			for _, path := range paths {
				for _, cc := range []string{"", "no-cache"} {
					got := mi.refused(path, cc, tc.reason, "%s %q", path, cc)
					assert.Equal(t, fmt.Sprint(mi.m.Applied()), got.header.Get(mirror.SeqHeader))
				}
			}
			assert.Empty(t, f.requests())
			assert.Len(t, f.afters, exports)
		})
	}
}

// pinnedTo is pins with the first closed at entry n, whose hash is that of the
// text given.
func pinnedTo(pins []did.RootPin, n int64, hash string) []did.RootPin {
	out := slices.Clone(pins)
	if len(hash) != 43 {
		hash = (&did.RegistryEntry{Prev: hash}).Hash()
	}
	out[0].ToN, out[0].HashAtToN = n, hash
	return out
}

// newPinned is a mirror of f with root keys of its own.
func newPinned(t *testing.T, f *feed, pins []did.RootPin) *mirrored {
	t.Helper()
	opts := storetest.New(t).MirrorOptions()
	opts.RootPins = pins
	st, err := store.NewMemoryStore(opts)
	require.NoError(t, err)
	return newMirrorWith(t, st, mirror.Options{Upstream: f.srv.URL, RootPins: pins}, zerolog.Nop())
}

// A pin that is closed at an entry says that the log goes at least that far. The
// mirror serves from the moment it has that entry.
func TestMirrorServesOnceItsPinsAreReached(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, hourAgo())
	d := person(t, log).DID
	short := slices.Clone(log.Lines)
	last := log.Entry(fx.Sign(did.KindSunset, ptr("2100-01-01T00:00:00Z"), nil, nil))
	pins := pinnedTo(fx.Pins, 2, last.Entry.Hash())
	f := newFeed(t, short)
	mi := newPinned(t, f, pins)
	mi.sync()
	assert.False(t, mi.m.Stale())
	mi.refused("/"+d, "", notPinned)
	f.serve(log.Lines)
	mi.sync()
	assert.Equal(t, http.StatusOK, mi.get("/"+d).status)
}

// sunset is what client.Sunset makes of the mirror's /health: a time, "none" or
// "unknown".
func (mi *mirrored) sunset() string {
	mi.t.Helper()
	srv := httptest.NewServer(adaptor.FiberApp(mi.app))
	defer srv.Close()
	got, err := client.New(srv.URL).Sunset(context.Background())
	if errors.Is(err, client.ErrSunsetUnknown) {
		return "unknown"
	}
	require.NoError(mi.t, err)
	if got == nil {
		return "none"
	}
	return got.Format(time.RFC3339)
}

// A sunset that dauth is told is null switches classical signatures on. So a
// mirror says null, or a time, only while it holds everything the upstream holds,
// and else that it does not know. dimocli and dauth read it with client.Sunset.
func TestStaleMirrorReportsSunsetUnknown(t *testing.T) {
	const value = "2100-01-01T00:00:00Z"
	fx := storetest.New(t)
	log := fx.Log(t, hourAgo())
	person(t, log)
	start := slices.Clone(log.Lines)
	log.Entry(fx.Sign(did.KindSunset, ptr(value), nil, nil))
	person(t, log)

	page := func(mi *mirrored) error {
		_, err := mi.m.SyncPage(context.Background())
		return err
	}

	f := newFeed(t, start)
	mi := newMirror(t, f.srv.URL, nil)
	assert.Equal(t, "unknown", mi.sunset(), "before the first page")
	mi.sync()
	assert.Equal(t, "none", mi.sunset())
	mi.clock.add(5*time.Second + time.Millisecond)
	assert.Equal(t, "unknown", mi.sunset(), "stale")
	s := mi.status()
	assert.True(t, s.Stale)
	assert.Equal(t, ptr(int64(5001)), s.LagMs)
	assert.Equal(t, int64(2), s.Seq)
	f.serve(log.Lines)
	mi.sync()
	assert.Equal(t, value, mi.sunset())
	mi.clock.add(time.Minute)
	assert.Equal(t, "unknown", mi.sunset(), "stale, with a sunset")

	// Fresh, but it knows that there is more than it holds.
	for name, tc := range map[string]struct {
		text string // of the entry's line
		want string // the error
	}{
		"a page cut short": {"", "unexpected EOF"},
		"halted":           {"{}", "carries no seq"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFeed(t, start)
			mi := newMirror(t, f.srv.URL, nil)
			mi.sync()
			f.serve(log.Lines)
			f.answers(func(w http.ResponseWriter, _ *http.Request) bool {
				w.Header().Set("Content-Type", "application/jsonl")
				w.Header().Set(mirror.SeqHeader, "4")
				if tc.text == "" {
					_, _ = io.WriteString(w, `{"seq":3,`)
				} else {
					_, _ = io.WriteString(w, tc.text+"\n")
				}
				return true
			})
			require.ErrorContains(t, page(mi), tc.want)
			assert.False(t, mi.m.Stale())
			assert.Equal(t, "unknown", mi.sunset())
		})
	}

	t.Run("catching up", func(t *testing.T) {
		f := newFeed(t, start)
		mi := newMirror(t, f.srv.URL, nil)
		mi.sync()
		f.serve(log.Lines[:3])
		f.mu.Lock()
		f.head = 4 // the page ends before it
		f.mu.Unlock()
		require.NoError(t, page(mi))
		assert.Equal(t, int64(3), mi.m.Applied())
		assert.False(t, mi.m.Stale())
		assert.Equal(t, "unknown", mi.sunset())
		f.serve(log.Lines)
		mi.sync()
		assert.Equal(t, value, mi.sunset())
		f.answers(func(w http.ResponseWriter, _ *http.Request) bool { w.WriteHeader(502); return true })
		require.Error(t, page(mi))
		assert.Equal(t, value, mi.sunset(), "an outage says nothing until the mirror is stale")

		f.answers(nil)
		f.serve(start)
		require.ErrorContains(t, page(mi), "was reset")
		assert.False(t, mi.m.Stale())
		assert.Equal(t, "unknown", mi.sunset(), "halted, at a registry that was reset")
	})

	t.Run("before its pins", func(t *testing.T) {
		mi := newPinned(t, newFeed(t, log.Lines), pinnedTo(fx.Pins, 3, "x"))
		mi.sync()
		assert.False(t, mi.m.Stale())
		assert.Equal(t, "unknown", mi.sunset())
	})
}

// ---------------------------------------------------------------- unknown DIDs

// Read-your-writes: a DID that the registry accepted after the mirror's last poll
// resolves through the mirror, on every route and with the registry's own bytes,
// because the mirror replayed its log. What does not verify is not served.
func TestUnknownDIDIsAVerifiedReplay(t *testing.T) {
	c := newCentral(t)
	story(t, c)
	proxy := newProxy(t, c)
	mi := newMirror(t, proxy.srv.URL, nil)
	mi.sync()
	applied := mi.m.Applied()

	k := newKey(t)
	gen, fresh := personGenesis(t, k)
	head := c.submit(fresh, gen)
	c.submit(fresh, personUpdate(t, k, k, head, "at://marker"))
	for _, route := range readRoutes {
		want, got := c.get("/"+fresh+route), mi.get("/"+fresh+route)
		assert.Equal(t, http.StatusOK, got.status, "%s %s", route, got.body)
		assert.Equal(t, want.body, got.body, route)
		assert.Equal(t, want.header.Get("Content-Type"), got.header.Get("Content-Type"), route)
		assert.Equal(t, "upstream", got.header.Get(mirror.SourceHeader), route)
		assert.Equal(t, fmt.Sprint(applied), got.header.Get(mirror.SeqHeader), route)
	}
	assert.Equal(t, applied, mi.m.Applied(), "it stores nothing of it")
	held, err := mi.st.Exists(context.Background(), fresh)
	require.NoError(t, err)
	assert.False(t, held)

	// A DID that neither has is a 404 of the mirror's own.
	got := mi.get("/" + nobody)
	assert.Equal(t, http.StatusNotFound, got.status)
	assert.JSONEq(t, `{"error":"DID not found"}`, got.body)

	otherGen, other := personGenesis(t, newKey(t))
	c.submit(other, otherGen)
	audit := "/" + fresh + "/log/audit"
	on := func(path string, edit func(r *reply)) func(string, *reply) {
		return func(p string, r *reply) {
			if p == path {
				edit(r)
			}
		}
	}
	replace := func(old, new string) func(r *reply) {
		return func(r *reply) {
			require.Contains(t, r.body, old)
			r.body = strings.Replace(r.body, old, new, 1)
		}
	}
	receipt := func(r *reply) string {
		lines, err := did.DecodeOpLines([]byte(r.body))
		require.NoError(t, err)
		return lines[1].Receipt
	}
	for name, edit := range map[string]func(path string, r *reply){
		"a changed operation":   on(audit, replace("at://marker", "at://forged")),
		"an operation missing":  on(audit, func(r *reply) { r.body = "[" + r.body[strings.Index(r.body, `,{"seq"`)+1:] }),
		"no receipt":            on(audit, func(r *reply) { replace(`,"receipt":"`+receipt(r)+`"`, "")(r) }),
		"an empty receipt":      on(audit, func(r *reply) { replace(receipt(r), "")(r) }),
		"an unknown field":      on(audit, replace(`"receipt":`, `"extra":1,"receipt":`)),
		"another DID's log":     on(audit, func(r *reply) { *r = c.get("/" + other + "/log/audit") }),
		"no log":                on(audit, func(r *reply) { r.body = "[]" }),
		"null":                  on(audit, func(r *reply) { r.body = "null" }),
		"a page in HTML":        on(audit, func(r *reply) { r.header.Set("Content-Type", "text/html"); r.body = "<html>at://marker</html>" }),
		"a page that says JSON": on(audit, func(r *reply) { r.body = "<html>at://marker</html>" }),
		"no page, in HTML":      on(audit, func(r *reply) { r.status = 404; r.header.Set("Content-Type", "text/html") }),
		"an error":              on(audit, func(r *reply) { r.status = 500 }),
		"a redirect":            on(audit, func(r *reply) { r.status = 302; r.header.Set("Location", c.srv.URL+audit) }),
		"half an answer": on(audit, func(r *reply) {
			r.header.Set("Content-Length", fmt.Sprint(len(r.body)))
			r.body = r.body[:len(r.body)/2]
		}),
		"too long an answer":      on(audit, func(r *reply) { r.body += strings.Repeat(" ", 25<<20) }),
		"no entries":              on("/registry/entries", func(r *reply) { r.body = "[]" }),
		"no answer for entries":   on("/registry/entries", func(r *reply) { r.status = 404 }),
		"a changed entry":         on("/registry/entries", replace(`"n":1`, `"n":2`)),
		"entries in another type": on("/registry/entries", func(r *reply) { r.header.Set("Content-Type", "application/jsonl") }),
	} {
		t.Run(name, func(t *testing.T) {
			proxy.edits(edit)
			for _, route := range readRoutes {
				got := mi.refused("/"+fresh+route, "", unverified, name)
				assert.NotContains(t, got.body, "marker")
			}
		})
	}
	proxy.edits(nil)
	assert.Equal(t, http.StatusOK, mi.get("/"+fresh).status, "it asks again the next time")

	c.srv.Close()
	mi.refused("/"+fresh, "", unverified)
	mi.refused("/"+nobody, "", unverified)
	assert.Equal(t, http.StatusOK, mi.get("/"+story2(t, mi)).status, "what it holds is still served")
}

// story2 is a DID that the mirror holds.
func story2(t *testing.T, mi *mirrored) string {
	t.Helper()
	lines, err := mi.st.Export(context.Background(), 1, 1)
	require.NoError(t, err)
	require.NotEmpty(t, lines)
	return lines[0].Op.DID
}

// proxy stands between a mirror and a central registry, and can change what the
// registry answers.
type proxy struct {
	srv  *httptest.Server
	mu   sync.Mutex
	edit func(path string, r *reply)
}

func newProxy(t *testing.T, c *central) *proxy {
	p := &proxy{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := http.NewRequest(http.MethodGet, c.srv.URL+r.URL.String(), nil)
		if err != nil {
			panic(err)
		}
		req.Header = r.Header.Clone()
		req.Header.Del("Accept-Encoding")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer func() { _ = resp.Body.Close() }()
		raw, _ := io.ReadAll(resp.Body)
		out := reply{resp.StatusCode, resp.Header, string(raw)}
		out.header.Del("Content-Length")
		p.mu.Lock()
		edit := p.edit
		p.mu.Unlock()
		if edit != nil {
			edit(r.URL.Path, &out)
		}
		for name, values := range out.header {
			w.Header()[name] = values
		}
		w.WriteHeader(out.status)
		_, _ = io.WriteString(w, out.body)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *proxy) edits(edit func(path string, r *reply)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.edit = edit
}

// The operation of a car that its controller signed after the sunset can be
// checked only with the controller's keys, which are in another log. The mirror
// fetches that too, and no more than sixteen of them.
func TestUnknownCarWithControlRevealReplaysItsControllersLog(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, hourAgo())
	logged := &logBuffer{}
	a := newAhead(t, fx, log)
	a.mirrored = newMirrorWith(t, nil, mirror.Options{Upstream: a.feed.srv.URL}, zerolog.New(logged))
	a.sync()
	car, controller := log.RevealedCar()
	a.publish()
	audit := func(d string) string { return "/" + d + "/log/audit" }
	want, err := json.Marshal(log.Of(car.DID))
	require.NoError(t, err)
	got := a.get(audit(car.DID))
	assert.Equal(t, http.StatusOK, got.status, got.body)
	assert.Equal(t, string(want), got.body)
	assert.Equal(t, []string{audit(car.DID), audit(controller), "/registry/entries"}, a.feed.requests(), "the entries come last")
	assert.Contains(t, a.get("/"+car.DID+"/data").body, log.Of(controller)[0].Operation.RotationKeys[0])

	// A controller that the upstream does not have, or whose log is not good, is no
	// reason to say that there is no car.
	whole := slices.Clone(log.Lines)
	a.feed.serve(slices.DeleteFunc(slices.Clone(whole), func(l did.Line) bool { return l.Op != nil && l.Op.DID == controller }))
	a.refused("/"+car.DID, "", unverified)
	i := slices.IndexFunc(whole, func(l did.Line) bool { return l.Op != nil && l.Op.DID == controller })
	bad := *whole[i].Op
	bad.Receipt = ""
	whole[i].Op = &bad
	a.feed.serve(whole)
	a.refused("/"+car.DID, "", unverified)
	a.feed.answers(func(_ http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == audit(controller) {
			panic(http.ErrAbortHandler) // hangs up
		}
		return false
	})
	a.refused("/"+car.DID, "", unverified)
	a.feed.answers(nil)
	assert.Equal(t, 3, logged.count("Read refused"))
	assert.Zero(t, logged.count(controller), "whose car it is does not go into the log")

	// The controllers' names are read before anything is verified.
	naming := func(controllers ...string) []string {
		lines := log.Lines[:1:1]
		for i, name := range controllers {
			l := car
			l.Seq += int64(i)
			reveal := *l.Operation.ControlReveal
			reveal.Controller = name
			l.Operation.ControlReveal = &reveal
			lines = append(lines, did.Line{Op: &l})
		}
		a.feed.requests()
		a.feed.serve(lines)
		a.refused("/"+car.DID, "", unverified)
		return a.feed.requests()
	}
	var many []string
	for i := range 17 {
		many = append(many, "did:dimo:bbbbbbbbbbbbbbbbbbbbbbb"+string(rune('a'+i)))
	}
	assert.Equal(t, []string{audit(car.DID)}, naming(many...))
	assert.Equal(t, []string{audit(car.DID), audit(many[0])}, naming(append(many[:16:16], many[:16]...)...), "each is counted once")
	assert.Equal(t, []string{audit(car.DID), "/registry/entries"}, naming(car.DID), "its own log is there already")
	for _, name := range []string{"", "x", "/export?after=0", "@127.0.0.1/x", "../registry/entries", nobody + "/data"} {
		assert.Equal(t, []string{audit(car.DID)}, naming(name), "%q", name)
	}
}

// ---------------------------------------------------------------- the latest

// Read-your-writes for an update: a read that asks for the latest (Cache-Control:
// no-cache) sees one that the mirror has not polled yet, verified like the rest.
// Without it the mirror answers from its own copy.
func TestLatestReadIsVerified(t *testing.T) {
	c := newCentral(t)
	story(t, c)
	k := newKey(t)
	gen, p := personGenesis(t, k)
	head := c.submit(p, gen)
	proxy := newProxy(t, c)
	mi := newMirror(t, proxy.srv.URL, nil)
	mi.sync()
	before := mi.get("/" + p).body
	c.submit(p, personUpdate(t, k, k, head, "at://updated"))

	plain := func(cacheControl string) {
		t.Helper()
		got := mi.getWith("/"+p, cacheControl)
		assert.Equal(t, http.StatusOK, got.status)
		assert.Equal(t, before, got.body, "a plain read is answered from the mirror's copy")
		assert.Empty(t, got.header.Get(mirror.SourceHeader))
	}
	plain("")
	plain("max-age=0")
	for _, cc := range []string{"no-cache", "max-age=0, No-Cache"} {
		for _, path := range []string{"/" + p, "/" + p + "/data", "/" + p + "/control", "/" + p + "/log/audit", "/registry/entries"} {
			want, got := c.get(path), mi.getWith(path, cc)
			assert.Equal(t, http.StatusOK, got.status, "%q %s", cc, path)
			assert.Equal(t, want.body, got.body, "%q %s", cc, path)
			assert.Equal(t, "upstream", got.header.Get(mirror.SourceHeader), "%q %s", cc, path)
		}
	}
	assert.Contains(t, mi.getWith("/"+p, "no-cache").body, "at://updated")
	assert.Equal(t, http.StatusNotFound, mi.getWith("/"+nobody, "no-cache").status)

	proxy.edits(func(path string, r *reply) { r.body = strings.Replace(r.body, "at://updated", "at://forged!", 1) })
	mi.refused("/"+p, "no-cache", unverified)
	plain("")
	proxy.edits(func(path string, r *reply) {
		if strings.HasSuffix(path, "/log/audit") {
			r.status, r.body = 404, `{"error":"DID not found"}`
		}
	})
	mi.refused("/"+p, "no-cache", unverified) // and no 404: the mirror holds it
	c.srv.Close()
	mi.refused("/"+p, "no-cache", unverified)
	mi.refused("/registry/entries", "no-cache", unverified)
	plain("")
	_, err := mi.m.SyncPage(context.Background())
	assert.Error(t, err)
	assert.Nil(t, mi.m.Halted(), "an upstream that does not answer is no reason to halt")
}

// ---------------------------------------------------------------- against what the mirror holds

// The mirror knows some of the log. An upstream that shows less of it, or
// something else, is not believed about the rest: most of all it cannot hide the
// sunset behind which a classical signature would count again.
func TestUpstreamThatHidesAnEntryIsRefused(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, hourAgo())
	k := newKey(t)
	one := log.Person(k, k.did, nil)
	two := log.Person(k, k.did, &one)
	before := *fx // signs another entry 2
	hiding := log.Branch()
	log.SunsetNow()
	a := newAhead(t, fx, log)

	// Whoever has the receipt key and, after the sunset, a forged classical
	// signature.
	hiding.Wait(time.Minute)
	hiding.Lines = append(hiding.Lines, did.Line{}) // the seq of the sunset
	forged := person(t, hiding)
	hiding.Lines = slices.Delete(hiding.Lines, 3, 4)
	a.feed.serve(hiding.Lines)
	a.refused("/"+forged.DID, "", unverified, "an unknown DID")
	a.refused("/"+one.DID, "no-cache", unverified, "the latest")
	a.refused("/registry/entries", "no-cache", unverified)

	other := log.Branch()
	entry := *log.Lines[3].Entry
	entry.Entry = before.Sign(did.KindSunset, ptr("2100-01-01T00:00:00Z"), nil, nil).Entry
	other.Lines[3] = storetest.Seal(t, fx.Receipt, did.Line{Entry: &entry})
	a.feed.serve(other.Lines)
	a.refused("/registry/entries", "no-cache", unverified, "another entry in its place")

	// The same for the operations of a DID that it holds.
	a.feed.serve(slices.Delete(slices.Clone(log.Lines), 2, 3))
	a.refused("/"+one.DID, "no-cache", unverified, "an operation taken back")
	a.feed.serve(slices.Delete(slices.Clone(log.Lines), 1, 3))
	a.refused("/"+one.DID, "no-cache", unverified, "a DID taken back")
	changed := slices.Clone(log.Lines)
	moved := two
	moved.CreatedAt = did.FormatCreatedAt(log.At().Add(-1500 * time.Millisecond))
	changed[2] = storetest.Seal(t, fx.Receipt, did.Line{Op: &moved})
	a.feed.serve(changed)
	a.refused("/"+one.DID, "no-cache", unverified, "another record in its place")

	a.publish()
	assert.Equal(t, http.StatusOK, a.getWith("/"+one.DID, "no-cache").status)
	assert.Equal(t, http.StatusOK, a.getWith("/registry/entries", "no-cache").status)
}

// Whoever has the receipt key can make up a DID's history, but not from before the
// last record that the mirror applied, neither by its time nor by its seq: the
// mirror had asked for everything up to there.
func TestVerifiedReadHasATimeFloor(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, hourAgo())
	for range 3 {
		person(t, log)
	}
	a := newAhead(t, fx, log) // up to seq 4
	last := log.At()

	k := newKey(t)
	forge := func(seq int64, at time.Time) string {
		branch := log.Branch()
		l := branch.Person(k, k.did, nil)
		l.Seq, l.CreatedAt = seq, did.FormatCreatedAt(at)
		a.feed.serve(append(slices.Clone(log.Lines), storetest.Seal(t, fx.Receipt, did.Line{Op: &l})))
		return "/" + l.DID
	}
	for name, l := range map[string]struct {
		seq int64
		at  time.Time
	}{
		"from before": {5, last.Add(-30 * time.Minute)}, "at the same time": {5, last}, "at a seq it has passed": {4, last.Add(time.Minute)},
		"in between": {3, last.Add(-1500 * time.Millisecond)},
	} {
		a.refused(forge(l.seq, l.at), "", unverified, name)
	}
	assert.Equal(t, http.StatusOK, a.get(forge(5, last.Add(time.Microsecond))).status, "what a stolen key can do")

	// The same for an entry that the mirror does not hold.
	honest := *fx
	branch := log.Branch()
	entry := branch.Entry(fx.Sign(did.KindSunset, ptr("2100-01-01T00:00:00Z"), nil, nil))
	for name, at := range map[string]time.Time{"from before": last.Add(-time.Minute), "at the same time": last} {
		early := entry
		early.CreatedAt = did.FormatCreatedAt(at)
		a.feed.serve(append(slices.Clone(log.Lines), storetest.Seal(t, fx.Receipt, did.Line{Entry: &early})))
		a.refused("/registry/entries", "no-cache", unverified, name)
	}
	a.feed.serve(branch.Lines)
	assert.Equal(t, http.StatusOK, a.getWith("/registry/entries", "no-cache").status)

	// A recovery that was signed while the log ended at seq 2 is void, since the
	// mirror holds a record after that. The DID's own log would not show it.
	for end, want := range map[int64]int{2: http.StatusServiceUnavailable, 3: http.StatusServiceUnavailable, 4: http.StatusOK} {
		signer, branch := honest, log.Branch()
		branch.Key = fx.Receipt2
		branch.Entry(signer.Sign(did.KindReceiptRecovery, ptr(last.Format("2006-01-02T15:04:05Z")), ptr(fx.Receipt2.DIDKey()), &end))
		d := person(t, branch).DID
		a.feed.serve(branch.Lines)
		assert.Equal(t, want, a.get("/"+d).status, "signed for a log that ends at %d", end)
	}
}

// ---------------------------------------------------------------- what is asked, and where

// A verified read asks the upstream's host and no other, whatever the request
// line says, and follows no redirect. A name that no DID can have is a 404
// without asking.
func TestVerifiedReadStaysOnTheUpstreamHost(t *testing.T) {
	var hits atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"secret":"internal"}`))
	}))
	t.Cleanup(other.Close)
	u, err := url.Parse(other.URL)
	require.NoError(t, err)

	fx := storetest.New(t)
	a := newAhead(t, fx, fx.Log(t, hourAgo()))
	for _, raw := range []string{
		"@" + u.Host + "/data", "@" + u.Host + "/x/control", "//" + u.Host + "/data",
		"http://" + u.Host + "/" + nobody + "/data", "/" + nobody + "@" + u.Host + "/data", "/..%2f..%2f@" + u.Host + "/data",
	} {
		req := httptest.NewRequest(http.MethodGet, "/placeholder", nil)
		req.RequestURI = raw
		resp, err := a.app.Test(req, -1)
		if err != nil {
			continue // the server refuses the request line outright
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.NotContains(t, string(body), "secret", raw)
	}
	assert.Subset(t, []string{"/" + nobody + "/log/audit"}, a.feed.requests())

	a.feed.answers(func(w http.ResponseWriter, r *http.Request) bool {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
		return true
	})
	a.refused("/"+nobody+"/data", "", unverified)
	assert.Zero(t, hits.Load(), "the mirror asked a host other than its upstream")
	a.feed.requests()

	for _, name := range []string{"x", "did:dimo:short", "did:dimo:AAAAAAAAAAAAAAAAAAAAAAAA", nobody + "a", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", nobody + "%2Fdata"} {
		for _, cc := range []string{"", "no-cache"} {
			assert.Equal(t, http.StatusNotFound, a.getWith("/"+name+"/data", cc).status, name)
		}
	}
	assert.Empty(t, a.feed.requests())
}

// ---------------------------------------------------------------- load

// bubble is a mirror whose upstream is a function call away, so that it can run in
// a synctest bubble: time passes there only while everybody waits.
type bubble struct {
	*mirrored
	feed *feed
	hold atomic.Pointer[chan struct{}] // requests for a log wait until it is closed
}

func newBubble(t *testing.T, log *storetest.Log, st store.Store, logger zerolog.Logger) *bubble {
	t.Helper()
	b := &bubble{feed: &feed{text: map[int64]string{}}}
	b.feed.serve(slices.Clone(log.Lines))
	b.mirrored = newMirrorWith(t, st, mirror.Options{Upstream: "http://registry.example", Client: &http.Client{Transport: b}}, logger)
	b.sync()
	return b
}

func (b *bubble) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	b.feed.ServeHTTP(w, r)
	if hold := b.hold.Load(); hold != nil && strings.HasSuffix(r.URL.Path, "/log/audit") {
		select {
		case <-*hold:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}
	return w.Result(), nil
}

func (b *bubble) holds() chan struct{} {
	hold := make(chan struct{})
	b.hold.Store(&hold)
	return hold
}

// read is a GET without a connection.
func (b *bubble) read(path, cacheControl string) reply {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, path, nil)
	r.Header.Set("Cache-Control", cacheControl)
	adaptor.FiberApp(b.app)(w, r)
	return reply{w.Code, w.Header(), w.Body.String()}
}

// An upstream that does not answer costs a reader five seconds.
func TestSlowUpstreamIsRefused(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := storetest.New(t).Log(t, hourAgo())
		b := newBubble(t, log, nil, zerolog.Nop())
		defer close(b.holds())
		start := time.Now()
		got := b.read("/"+nobody, "")
		assert.Equal(t, http.StatusServiceUnavailable, got.status)
		assert.Contains(t, got.body, unverified)
		assert.Equal(t, 5*time.Second, time.Since(start))
	})
}

// Anybody can ask for DIDs that nobody has. Eight at a time are looked up, and the
// next one is told to come back. What the mirror holds is served all the while.
func TestAtMostEightReplaysAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		log := storetest.New(t).Log(t, hourAgo())
		held := person(t, log).DID
		b := newBubble(t, log, nil, zerolog.Nop())
		hold := b.holds()
		var wg sync.WaitGroup
		for i := range 8 {
			wg.Go(func() {
				assert.Equal(t, http.StatusNotFound, b.read("/did:dimo:bbbbbbbbbbbbbbbbbbbbbbb"+string(rune('a'+i)), "").status)
			})
		}
		synctest.Wait()
		for _, cc := range []string{"", "no-cache"} {
			got := b.read("/"+nobody, cc)
			assert.Equal(t, http.StatusServiceUnavailable, got.status)
			assert.Contains(t, got.body, busy)
			assert.Equal(t, "1", got.header.Get("Retry-After"))
		}
		assert.Equal(t, http.StatusOK, b.read("/"+held, "").status)
		close(hold)
		wg.Wait()
		assert.Len(t, b.feed.requests(), 8)
		assert.Equal(t, http.StatusNotFound, b.read("/"+nobody, "").status)
	})
}

// Reads of one DID that come together share one replay, whatever they ask of it.
// But a read never gets what was fetched before it came: whoever updates a DID and
// then reads it must see the update.
func TestOverlappingReadsShareAReplay(t *testing.T) {
	for _, cc := range []string{"", "no-cache"} {
		t.Run("cache control "+cc, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				log := storetest.New(t).Log(t, hourAgo())
				b := newBubble(t, log, nil, zerolog.Nop())
				k := newKey(t)
				one := log.Person(k, k.did, nil)
				b.feed.serve(slices.Clone(log.Lines))
				hold := b.holds()

				var wg sync.WaitGroup
				read := func(want string, routes ...string) {
					for _, route := range routes {
						wg.Go(func() {
							got := b.read("/"+one.DID+route, cc)
							assert.Equal(t, http.StatusOK, got.status, got.body)
							if route == "/data" {
								assert.Contains(t, got.body, want)
							}
						})
					}
				}
				read(one.CID, "/data", "/data", "/log/audit", "")
				synctest.Wait()
				time.Sleep(time.Second)
				two := log.Person(k, k.did, &one)
				b.feed.serve(slices.Clone(log.Lines))
				read(two.CID, "/data", "/log/audit", "/data")
				synctest.Wait()
				audit := strings.TrimSpace("/" + one.DID + "/log/audit " + cc)
				assert.Equal(t, []string{audit}, b.feed.requests())
				close(hold)
				wg.Wait()
				var audits int
				for _, path := range b.feed.requests() {
					if path == audit {
						audits++
					}
				}
				assert.Equal(t, 1, audits, "one more for all that came later")
			})
		})
	}
}

// A mirror in between answers a plain read from its own copy, so a read for the
// latest does not make do with what a plain one is waiting for.
func TestLatestReadSharesNoPlainOne(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBubble(t, storetest.New(t).Log(t, hourAgo()), nil, zerolog.Nop())
		hold := b.holds()
		var wg sync.WaitGroup
		for _, cc := range []string{"", "no-cache"} {
			wg.Go(func() { assert.Equal(t, http.StatusNotFound, b.read("/"+nobody, cc).status) })
			synctest.Wait()
		}
		audit := "/" + nobody + "/log/audit"
		assert.Equal(t, []string{audit, audit + " no-cache"}, b.feed.requests())
		close(hold)
		wg.Wait()
	})
}

// brokenStore is a store whose reads begin to fail, one of them by a programming
// mistake.
type brokenStore struct {
	store.Store
	on atomic.Bool
}

func (s *brokenStore) Exists(ctx context.Context, d string) (bool, error) {
	if s.on.Load() {
		return false, io.ErrUnexpectedEOF
	}
	return s.Store.Exists(ctx, d)
}

func (s *brokenStore) GetLatest(ctx context.Context, d string) (*store.OperationRecord, error) {
	if s.on.Load() {
		return nil, io.ErrUnexpectedEOF
	}
	return s.Store.GetLatest(ctx, d)
}

func (s *brokenStore) Entries(ctx context.Context) ([]store.EntryRecord, error) {
	if s.on.Load() {
		panic("a mistake")
	}
	return s.Store.Entries(ctx)
}

// A mirror that cannot tell whether it holds a DID does not say that there is
// none.
func TestUnreadableStoreIsNo404(t *testing.T) {
	fx := storetest.New(t)
	log := fx.Log(t, hourAgo())
	f := newFeed(t, slices.Clone(log.Lines))
	st := &brokenStore{Store: mirrorStore(t)}
	mi := newMirror(t, f.srv.URL, st)
	mi.sync()
	d := person(t, log).DID
	f.serve(log.Lines)
	for _, route := range readRoutes {
		st.on.Store(true)
		assert.Equal(t, http.StatusInternalServerError, mi.get("/"+d+route).status, route)
		assert.Empty(t, f.requests(), route)
		st.on.Store(false)
		assert.Equal(t, http.StatusOK, mi.get("/"+d+route).status, route)
		f.requests()
	}
}

// A panic is for the log, not for whoever asked. It takes no place from the reads
// after it.
func TestPanicInAReplayIsNotShown(t *testing.T) {
	log := storetest.New(t).Log(t, hourAgo())
	f := newFeed(t, log.Lines)
	st := &brokenStore{Store: mirrorStore(t)}
	logged := &logBuffer{}
	mi := newMirrorWith(t, st, mirror.Options{Upstream: f.srv.URL}, zerolog.New(logged))
	mi.sync()
	st.on.Store(true)
	for range 10 {
		got := mi.refused("/registry/entries", "no-cache", unverified)
		assert.NotContains(t, got.body, "mistake")
	}
	assert.Equal(t, 10, logged.count(`"panic":"a mistake"`))
	assert.Positive(t, logged.count("fetch.go"), "the stack is in the log")
	st.on.Store(false)
	assert.Equal(t, http.StatusOK, mi.getWith("/registry/entries", "no-cache").status)
}

// ---------------------------------------------------------------- chains

// A mirror can follow another one. Each hop verifies for itself, a read for the
// latest goes all the way, and one that cannot vouch for its log stops those
// behind it from serving it as the latest.
func TestChainedMirrors(t *testing.T) {
	c := newCentral(t)
	dids := story(t, c)
	first := newMirror(t, c.srv.URL, nil)
	var handler atomic.Pointer[mirrored]
	handler.Store(first)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		adaptor.FiberApp(handler.Load().app)(w, r)
	}))
	t.Cleanup(srv.Close)
	second := newMirror(t, srv.URL, nil)

	_, err := second.m.SyncPage(context.Background())
	require.ErrorContains(t, err, "503", "the first has never caught up")
	first.sync()
	second.sync()
	assert.Equal(t, first.m.Applied(), second.m.Applied())
	same := func(path, cacheControl, source string) {
		t.Helper()
		want, got := c.get(path), second.getWith(path, cacheControl)
		assert.Equal(t, want.status, got.status, "%s %s", path, got.body)
		assert.Equal(t, want.body, got.body, path)
		assert.Equal(t, source, got.header.Get(mirror.SourceHeader), path)
	}
	for _, d := range dids {
		for _, route := range readRoutes {
			same("/"+d+route, "", "")
		}
	}

	// Neither mirror has polled since these.
	k := newKey(t)
	gen, p := personGenesis(t, k)
	head := c.submit(p, gen)
	for _, route := range readRoutes {
		same("/"+p+route, "", "upstream")
	}
	first.sync()
	second.sync()
	c.submit(p, personUpdate(t, k, k, head, "at://updated"))
	assert.NotContains(t, second.get("/"+p).body, "at://updated")
	for _, route := range readRoutes {
		same("/"+p+route, "no-cache", "upstream")
	}
	assert.Contains(t, second.getWith("/"+p, "no-cache").body, "at://updated")

	// The first loses its upstream. The second reaches the first as before, and is
	// not told that it has everything.
	first.clock.add(time.Minute)
	second.clock.add(time.Minute)
	_, err = second.m.SyncPage(context.Background())
	require.ErrorContains(t, err, "503")
	second.refused("/"+p, "", behind)

	// The first is rebuilt from nothing. It holds less than the second for a while,
	// which must not look like a registry that was reset.
	rebuilt := newMirror(t, c.srv.URL, nil)
	handler.Store(rebuilt)
	_, err = second.m.SyncPage(context.Background())
	require.ErrorContains(t, err, "503")
	assert.Nil(t, second.m.Halted())
	rebuilt.sync()
	second.sync()
	assert.Contains(t, second.get("/"+p).body, "at://updated")
}
