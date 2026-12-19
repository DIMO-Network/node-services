package admit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/did-directory/pkg/provenance"
	"github.com/DIMO-Network/node-services/din/internal/convert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	relay = "did:dimo:flespi"
	car   = "did:dimo:car1"
	grant = "at://did:dimo:owner/dimo.delegation/source"
)

// keys maps a kid to its public key, standing in for the directory.
type keys map[string]*ecdsa.PublicKey

func (k keys) Key(_ context.Context, kid string) (*didkey.PublicKey, error) {
	pub, ok := k[kid]
	if !ok {
		return nil, provenance.ErrUnknownKey
	}
	return didkey.FromECDSA(pub)
}

// grants answers like the org host: a grant for the pairs it holds, a
// refusal otherwise, or an outage when down.
type grants struct {
	held  map[string]string // vehicle -> grant
	down  bool
	calls int
}

func (g *grants) Authorize(_ context.Context, source, vehicle string, abilities []string) (string, error) {
	g.calls++
	if g.down {
		return "", fmt.Errorf("%w: connection refused", ErrUnavailable)
	}
	if source == relay && len(abilities) == 1 && abilities[0] == "telemetry:write" {
		if uri, ok := g.held[vehicle]; ok {
			return uri, nil
		}
	}
	return "", &Refusal{Code: "not_covered", Message: "no grant covers " + vehicle}
}

type fixture struct {
	t        *testing.T
	admit    *Admitter
	grants   *grants
	relay    provenance.Signer
	relayKey *ecdsa.PrivateKey
	machine  provenance.Signer
	mid      string
	now      time.Time
}

func newFixture(t *testing.T) *fixture {
	relayKey := newKey(t)
	machineKey := newKey(t)
	mid, err := didkey.Encode(&machineKey.PublicKey)
	require.NoError(t, err)
	mkid := mid + "#" + strings.TrimPrefix(mid, "did:key:")
	g := &grants{held: map[string]string{car: grant}}
	f := &fixture{
		t: t, grants: g, mid: mid, relayKey: relayKey,
		relay:   provenance.Signer{Key: relayKey, KID: relay + "#signing"},
		machine: provenance.Signer{Key: machineKey, KID: mkid},
		now:     time.Date(2026, 10, 27, 9, 0, 0, 0, time.UTC),
	}
	f.admit = &Admitter{
		Keys:       keys{relay + "#signing": &relayKey.PublicKey, mkid: &machineKey.PublicKey},
		Authorizer: g,
		Now:        func() time.Time { return f.now },
	}
	return f
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

// data has odd spacing on purpose: the signature covers these exact bytes.
const data = `{"signals": [ {"name":"speed","timestamp":"2026-10-27T08:59:00Z","value":42} ]}`

type event struct {
	hdr   provenance.Header
	extra map[string]any
}

func (f *fixture) event(subject string) event {
	return event{hdr: provenance.Header{
		ID: "evt-" + subject, Source: relay, Producer: f.mid, Subject: subject,
		Type: "dimo.status", Time: time.Date(2026, 10, 27, 8, 59, 0, 0, time.UTC),
		DataVersion: "default/v1.0", DataContentType: "application/json",
	}, extra: map[string]any{}}
}

// signed adds both signatures over e as it stands.
func (f *fixture) signed(e event) event {
	for _, s := range []struct {
		signer provenance.Signer
		attr   string
	}{{f.relay, provenance.SourceSignatureAttr}, {f.machine, provenance.ProducerSignatureAttr}} {
		jws, err := s.signer.Sign(e.hdr, []byte(data))
		require.NoError(f.t, err)
		e.extra[s.attr] = jws
	}
	return e
}

func (e event) json() string {
	m := map[string]any{
		"specversion": "1.0", "id": e.hdr.ID, "source": e.hdr.Source, "producer": e.hdr.Producer,
		"subject": e.hdr.Subject, "type": e.hdr.Type, "dataversion": e.hdr.DataVersion,
		"datacontenttype": e.hdr.DataContentType,
	}
	if !e.hdr.Time.IsZero() {
		m["time"] = e.hdr.Time.Format(time.RFC3339Nano)
	}
	for k, v := range e.extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	// data goes in verbatim, as a sender's encoder would write it.
	return strings.TrimSuffix(string(b), "}") + `,"data":` + data + "}"
}

func TestAdmit_StoresTheEventAsSentPlusArrivalAndGrant(t *testing.T) {
	f := newFixture(t)
	e := f.signed(f.event(car))
	e.extra[ArrivedAtAttr] = "1999-01-01T00:00:00Z" // a source cannot pick these
	e.extra[GrantAttr] = "at://did:dimo:x/dimo.delegation/forged"

	events, err := f.admit.Admit(context.Background(), relay, []byte(e.json()))
	require.NoError(t, err)
	require.Len(t, events, 1)
	ev := events[0]
	assert.Equal(t, data, string(ev.Data), "data is stored byte for byte")
	assert.Equal(t, relay, ev.Source)
	assert.Equal(t, f.mid, ev.Producer)
	assert.Equal(t, "dimo.status", ev.Type, "type is the sender's, not inferred")
	assert.Equal(t, "2026-10-27T09:00:00Z", ev.Extras[ArrivedAtAttr])
	assert.Equal(t, grant, ev.Extras[GrantAttr])
	assert.Equal(t, e.extra[provenance.SourceSignatureAttr], ev.Extras[provenance.SourceSignatureAttr], "signatures are kept")
	assert.Equal(t, e.extra[provenance.ProducerSignatureAttr], ev.Extras[provenance.ProducerSignatureAttr])

	// What is stored still verifies.
	h := provenance.Header{ID: ev.ID, Source: ev.Source, Producer: ev.Producer, Subject: ev.Subject,
		Type: ev.Type, Time: ev.Time, DataVersion: ev.DataVersion, DataContentType: ev.DataContentType}
	_, err = provenance.Verify(context.Background(), f.admit.Keys, h, ev.Data, provenance.Signatures{
		Source: ev.Extras[provenance.SourceSignatureAttr].(string), Producer: ev.Extras[provenance.ProducerSignatureAttr].(string),
	})
	assert.NoError(t, err)
}

func TestAdmit_SourceMustBeTheCertificates(t *testing.T) {
	f := newFixture(t)
	_, err := f.admit.Admit(context.Background(), "did:dimo:someoneelse", []byte(f.signed(f.event(car)).json()))
	assert.ErrorIs(t, err, ErrForbidden)
}

func TestAdmit_Signatures(t *testing.T) {
	f := newFixture(t)
	e := f.signed(f.event(car))
	delete(e.extra, provenance.ProducerSignatureAttr)
	_, err := f.admit.Admit(context.Background(), relay, []byte(e.json()))
	assert.ErrorIs(t, err, ErrForbidden, "a DID producer must sign")

	e = f.signed(f.event(car))
	e.hdr.Time = e.hdr.Time.Add(time.Second) // signed for another time
	_, err = f.admit.Admit(context.Background(), relay, []byte(e.json()))
	assert.ErrorIs(t, err, ErrForbidden)
	assert.Zero(t, f.grants.calls, "signatures are checked before the host is asked")
}

func TestAdmit_Grants(t *testing.T) {
	f := newFixture(t)
	other := f.signed(f.event("did:dimo:car2"))
	_, err := f.admit.Admit(context.Background(), relay, []byte(other.json()))
	assert.ErrorIs(t, err, ErrForbidden)
	var refusal *Refusal
	assert.ErrorAs(t, err, &refusal)

	// Answers are reused for a while, refusals for less.
	_, err = f.admit.Admit(context.Background(), relay, []byte(f.signed(f.event(car)).json()))
	require.NoError(t, err)
	_, err = f.admit.Admit(context.Background(), relay, []byte(f.signed(f.event(car)).json()))
	require.NoError(t, err)
	assert.Equal(t, 2, f.grants.calls)

	f.now = f.now.Add(2 * time.Minute)
	delete(f.grants.held, car) // revoked
	_, err = f.admit.Admit(context.Background(), relay, []byte(f.signed(f.event(car)).json()))
	assert.ErrorIs(t, err, ErrForbidden, "a revoked grant stops writes once the answer expires")

	// An outage is not remembered as a refusal.
	f.now = f.now.Add(time.Minute)
	f.grants.down = true
	_, err = f.admit.Admit(context.Background(), relay, []byte(f.signed(f.event(car)).json()))
	assert.ErrorIs(t, err, ErrUnavailable)
	f.grants.down = false
	f.grants.held[car] = grant
	_, err = f.admit.Admit(context.Background(), relay, []byte(f.signed(f.event(car)).json()))
	assert.NoError(t, err)
}

func TestAdmit_FillsInNothing(t *testing.T) {
	f := newFixture(t)
	e := f.signed(f.event(car))
	e.hdr.Time = time.Time{} // sent without one
	_, err := f.admit.Admit(context.Background(), relay, []byte(e.json()))
	assert.ErrorIs(t, err, convert.ErrValidation, "din may not fill in a signed time")

	e = f.event(car)
	e.hdr.DataContentType = ""
	_, err = f.admit.Admit(context.Background(), relay, []byte(f.signed(e).json()))
	assert.ErrorIs(t, err, convert.ErrValidation)
}

func TestAdmit_SubjectIsADID(t *testing.T) {
	f := newFixture(t)
	for _, s := range []string{"did:dimo:../../x", "did:dimo:a/b", "car1", "did:dimo:"} {
		_, err := f.admit.Admit(context.Background(), relay, []byte(f.signed(f.event(s)).json()))
		assert.ErrorIs(t, err, convert.ErrValidation, s)
	}
}

func TestAdmit_BatchIsAllOrNothing(t *testing.T) {
	f := newFixture(t)
	good := f.signed(f.event(car)).json()
	body := "[" + good + "," + good + "]"
	events, err := f.admit.Admit(context.Background(), relay, []byte(body))
	require.NoError(t, err)
	assert.Len(t, events, 2)

	body = "[" + good + "," + f.signed(f.event("did:dimo:car2")).json() + "]"
	_, err = f.admit.Admit(context.Background(), relay, []byte(body))
	assert.ErrorIs(t, err, ErrForbidden)

	_, err = f.admit.Admit(context.Background(), relay, []byte("[]"))
	assert.ErrorIs(t, err, convert.ErrValidation)
}

func TestOrgHost(t *testing.T) {
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	var got authorizeRequest
	status, answer := http.StatusOK, `{"chain":["`+grant+`"],"live":["telemetry:write"]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/authorize", r.URL.Path)
		assert.Equal(t, "DPoP din-token", r.Header.Get("Authorization"))
		_, err := dpop.NewVerifier().Verify(r.Header.Get("DPoP"), r.Method, "http://"+r.Host+r.URL.Path, "din-token")
		assert.NoError(t, err)
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		w.WriteHeader(status)
		_, _ = w.Write([]byte(answer))
	}))
	defer srv.Close()
	host := &OrgHost{BaseURL: srv.URL, Key: key, Identity: func(context.Context) (string, error) { return "din-token", nil }}

	uri, err := host.Authorize(context.Background(), relay, car, []string{"telemetry:write"})
	require.NoError(t, err)
	assert.Equal(t, grant, uri)
	assert.Equal(t, authorizeRequest{AnyGrant: true, Caller: relay, Vehicle: car, Abilities: []string{"telemetry:write"}}, got)

	status, answer = http.StatusForbidden, `{"error":"no grant","code":"not_covered"}`
	_, err = host.Authorize(context.Background(), relay, car, []string{"telemetry:write"})
	var refusal *Refusal
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, "not_covered", refusal.Code)

	// The host refusing din itself is din's problem, not the source's.
	status, answer = http.StatusForbidden, `{"error":"only a configured issuer may call /authorize"}`
	_, err = host.Authorize(context.Background(), relay, car, []string{"telemetry:write"})
	assert.ErrorIs(t, err, ErrUnavailable)
	assert.False(t, errors.As(err, &refusal))
}

// timed is f.event(car) sent at t, signed.
func (f *fixture) timed(t time.Time) event {
	e := f.event(car)
	e.hdr.Time = t
	return f.signed(e)
}

// A relay's event time must lie within [now-MaxEventAge, now+TimeSkew]:
// a broken or runaway clock is refused, not stored in a stray partition.
// The bounds themselves are admitted.
func TestAdmit_EventTimeWindow(t *testing.T) {
	f := newFixture(t)
	const year = 365 * 24 * time.Hour
	for _, tc := range []struct {
		name string
		at   time.Time
		ok   bool
	}{
		{"2099", time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC), false},
		{"1970", time.Unix(1, 0).UTC(), false},
		{"now+4m", f.now.Add(4 * time.Minute), true},
		{"now+skew exactly", f.now.Add(5 * time.Minute), true},
		{"now+skew+1s", f.now.Add(5*time.Minute + time.Second), false},
		{"now-364d", f.now.Add(-364 * 24 * time.Hour), true},
		{"now-365d+1m", f.now.Add(-year + time.Minute), true},
		{"now-365d exactly", f.now.Add(-year), true},
		{"now-366d", f.now.Add(-366 * 24 * time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.grants.calls = 0
			_, err := f.admit.Admit(context.Background(), relay, []byte(f.timed(tc.at).json()))
			if tc.ok {
				assert.NoError(t, err)
				return
			}
			assert.ErrorIs(t, err, convert.ErrValidation)
			assert.Zero(t, f.grants.calls, "a bad time is refused before the host is asked")
		})
	}

	// Injected bounds replace the defaults.
	f.admit.MaxEventAge, f.admit.TimeSkew = time.Hour, time.Minute
	_, err := f.admit.Admit(context.Background(), relay, []byte(f.timed(f.now.Add(-2*time.Hour)).json()))
	assert.ErrorIs(t, err, convert.ErrValidation, "older than MaxEventAge")
	_, err = f.admit.Admit(context.Background(), relay, []byte(f.timed(f.now.Add(2*time.Minute)).json()))
	assert.ErrorIs(t, err, convert.ErrValidation, "further ahead than TimeSkew")
	_, err = f.admit.Admit(context.Background(), relay, []byte(f.timed(f.now.Add(-59*time.Minute)).json()))
	assert.NoError(t, err)
}

// One event out of the window refuses the whole batch, names its index, and
// costs no directory or host call: every event's header and time are checked
// before any signature or grant.
func TestAdmit_BadEventRefusesTheBatchAndNamesItsIndex(t *testing.T) {
	f := newFixture(t)
	good := f.signed(f.event(car)).json()
	bad := f.timed(time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)).json()
	_, err := f.admit.Admit(context.Background(), relay, []byte("["+good+","+good+","+bad+"]"))
	require.ErrorIs(t, err, convert.ErrValidation)
	assert.Contains(t, err.Error(), "event 2 ")
	assert.Zero(t, f.grants.calls)
}

// A batch at every cap at once is admitted: MaxEvents events, timed at
// now+skew and now-365d+1m.
func TestAdmit_BatchAtTheCapsIsAdmitted(t *testing.T) {
	f := newFixture(t)
	edges := []string{
		f.timed(f.now.Add(5 * time.Minute)).json(),
		f.timed(f.now.Add(-365*24*time.Hour + time.Minute)).json(),
	}
	parts := make([]string, DefaultMaxEvents)
	for i := range parts {
		parts[i] = edges[i%2]
	}
	events, err := f.admit.Admit(context.Background(), relay, []byte("["+strings.Join(parts, ",")+"]"))
	require.NoError(t, err)
	assert.Len(t, events, 1000)
}

// More than MaxEvents events are refused before any is checked, and the
// error names the cap.
func TestAdmit_EventCap(t *testing.T) {
	f := newFixture(t)
	good := f.signed(f.event(car)).json()
	parts := make([]string, 1001)
	for i := range parts {
		parts[i] = good
	}
	_, err := f.admit.Admit(context.Background(), relay, []byte("["+strings.Join(parts, ",")+"]"))
	require.ErrorIs(t, err, ErrTooManyEvents)
	assert.Contains(t, err.Error(), "1000")
	assert.Zero(t, f.grants.calls)

	f.admit.MaxEvents = 2
	_, err = f.admit.Admit(context.Background(), relay, []byte("["+good+","+good+","+good+"]"))
	require.ErrorIs(t, err, ErrTooManyEvents)
	assert.Contains(t, err.Error(), "at most 2")
	_, err = f.admit.Admit(context.Background(), relay, []byte("["+good+","+good+"]"))
	assert.NoError(t, err)
}

// directory serves relay's DID document for the relay key, or answers status
// when it is set; hang holds each request until the test ends.
type directory struct {
	srv      *httptest.Server
	mu       sync.Mutex
	doc      string
	status   atomic.Int32
	hang     atomic.Bool
	released chan struct{}
	once     sync.Once
	gets     atomic.Int32
}

// release lets held requests through.
func (d *directory) release() { d.once.Do(func() { close(d.released) }) }

func newDirectory(t *testing.T, kids map[string]*ecdsa.PublicKey) *directory {
	t.Helper()
	d := &directory{released: make(chan struct{})}
	d.setKeys(t, kids)
	done := make(chan struct{})
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.gets.Add(1)
		if d.hang.Load() {
			select {
			case <-d.released:
			case <-done:
				return
			case <-r.Context().Done():
				return
			}
		}
		if s := d.status.Load(); s != 0 {
			http.Error(w, "refused", int(s))
			return
		}
		if r.URL.Path != "/"+relay {
			http.NotFound(w, r)
			return
		}
		d.mu.Lock()
		doc := d.doc
		d.mu.Unlock()
		_, _ = w.Write([]byte(doc))
	}))
	t.Cleanup(func() { close(done); d.srv.Close() })
	return d
}

// setKeys replaces the relay's verification methods.
func (d *directory) setKeys(t *testing.T, kids map[string]*ecdsa.PublicKey) {
	t.Helper()
	vms := []map[string]string{}
	for kid, pub := range kids {
		k, err := didkey.FromECDSA(pub)
		require.NoError(t, err)
		vms = append(vms, map[string]string{"id": kid, "type": "Multikey", "controller": relay, "publicKeyMultibase": k.Multibase()})
	}
	b, err := json.Marshal(map[string]any{"id": relay, "verificationMethod": vms})
	require.NoError(t, err)
	d.mu.Lock()
	d.doc = string(b)
	d.mu.Unlock()
}

// The directory's answer decides the class: a DID it refuses to resolve
// (unknown, deactivated, unusable, malformed) is the source's fault and
// final, so 403; a directory that is busy, failing or slow is an outage, so
// a retryable 503.
func TestAdmit_DirectoryRefusals(t *testing.T) {
	for _, tc := range []struct {
		status int
		hang   bool
		want   error
	}{
		{status: http.StatusNotFound, want: ErrForbidden},
		{status: http.StatusGone, want: ErrForbidden},
		{status: http.StatusUnprocessableEntity, want: ErrForbidden},
		{status: http.StatusBadRequest, want: ErrForbidden},
		{status: http.StatusTooManyRequests, want: ErrUnavailable},
		{status: http.StatusInternalServerError, want: ErrUnavailable},
		{status: http.StatusServiceUnavailable, want: ErrUnavailable},
		{status: http.StatusRequestTimeout, want: ErrUnavailable},
		{hang: true, want: ErrUnavailable},
	} {
		t.Run(fmt.Sprintf("%d hang=%v", tc.status, tc.hang), func(t *testing.T) {
			f := newFixture(t)
			dir := newDirectory(t, nil)
			dir.status.Store(int32(tc.status))
			dir.hang.Store(tc.hang)
			f.admit.Keys = NewKeyCache(client.New(dir.srv.URL), time.Minute)
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			_, err := f.admit.Admit(ctx, relay, []byte(f.signed(f.event(car)).json()))
			require.ErrorIs(t, err, tc.want)
			other := ErrForbidden
			if errors.Is(tc.want, ErrForbidden) {
				other = ErrUnavailable
			}
			assert.NotErrorIs(t, err, other)
			assert.Zero(t, f.grants.calls)
		})
	}
}

// The grant cache drops expired answers when it fills, not the live ones.
func TestAdmit_GrantCacheSweepsExpired(t *testing.T) {
	f := newFixture(t)
	f.admit.cache = map[cacheKey]cached{}
	for i := range maxCached - 1 {
		f.admit.cache[cacheKey{relay, fmt.Sprintf("did:dimo:old%d", i), "telemetry:write"}] = cached{grant: grant, until: f.now.Add(-time.Second)}
	}
	live := cacheKey{relay, "did:dimo:live", "telemetry:write"}
	f.admit.cache[live] = cached{grant: grant, until: f.now.Add(time.Minute)}

	_, err := f.admit.Admit(context.Background(), relay, []byte(f.signed(f.event(car)).json()))
	require.NoError(t, err)
	assert.Len(t, f.admit.cache, 2, "the expired answers are swept")
	assert.Contains(t, f.admit.cache, live, "a live answer survives the sweep")
	assert.Contains(t, f.admit.cache, cacheKey{relay, car, "telemetry:write"})
}

// blockingGrants holds every Authorize until release is closed and counts
// the calls.
type blockingGrants struct {
	release chan struct{}
	calls   atomic.Int32
}

func (b *blockingGrants) Authorize(context.Context, string, string, []string) (string, error) {
	b.calls.Add(1)
	<-b.release
	return grant, nil
}

// Concurrent misses on one (source, vehicle, ability) ask the host once.
func TestAdmit_ConcurrentGrantMissesCollapse(t *testing.T) {
	f := newFixture(t)
	g := &blockingGrants{release: make(chan struct{})}
	f.admit.Authorizer = g
	const n = 8
	var waiting sync.WaitGroup
	waiting.Add(n)
	f.admit.waiting = waiting.Done
	body := []byte(f.signed(f.event(car)).json())
	errs := make(chan error, n)
	for range n {
		go func() {
			_, err := f.admit.Admit(context.Background(), relay, body)
			errs <- err
		}()
	}
	waitFor(t, &waiting)
	close(g.release)
	for range n {
		require.NoError(t, <-errs)
	}
	assert.Equal(t, int32(1), g.calls.Load())
}
