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
	"slices"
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
	"golang.org/x/time/rate"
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
	mu    sync.Mutex
	calls int
}

func (g *grants) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

func (g *grants) Authorize(_ context.Context, source, vehicle string, abilities []string) (string, error) {
	g.mu.Lock()
	g.calls++
	g.mu.Unlock()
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
	t        testing.TB
	admit    *Admitter
	grants   *grants
	relay    provenance.Signer
	relayKey *ecdsa.PrivateKey
	machine  provenance.Signer
	mid      string
	now      time.Time
}

func newFixture(t testing.TB) *fixture {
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

func newKey(t testing.TB) *ecdsa.PrivateKey {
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
	assert.Zero(t, f.grants.count(), "signatures are checked before the host is asked")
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
	assert.Equal(t, 2, f.grants.count())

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
	assert.Equal(t, authorizeRequest{AnyGrant: true, Caller: relay, Vehicle: car, Abilities: []string{"telemetry:write"}, Background: true}, got)

	status, answer = http.StatusForbidden, `{"error":"no grant","code":"not_covered"}`
	_, err = host.Authorize(context.Background(), relay, car, []string{"telemetry:write"})
	var refusal *Refusal
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, "not_covered", refusal.Code)

	// The host refusing din itself is din's problem, not the source's.
	for _, answer = range []string{
		`{"error":"only a configured issuer may call /authorize"}`,
		`{"error":"a registered issuer's token may only call /authorize","code":"issuer_scope"}`,
		`{"error":"this needs a token with scope read","code":"insufficient_scope"}`,
	} {
		_, err = host.Authorize(context.Background(), relay, car, []string{"telemetry:write"})
		assert.ErrorIs(t, err, ErrUnavailable, answer)
		assert.ErrorIs(t, err, ErrNotIssuer, answer)
		assert.False(t, errors.As(err, &refusal), answer)
	}
	// So is one that doesn't know this node, whatever code comes with it.
	status, answer = http.StatusUnauthorized, `{"error":"unauthenticated: unknown issuer","code":"invalid_token"}`
	_, err = host.Authorize(context.Background(), relay, car, []string{"telemetry:write"})
	assert.ErrorIs(t, err, ErrUnavailable)
	assert.ErrorIs(t, err, ErrNotIssuer)
	assert.False(t, errors.As(err, &refusal))
}

// The org host limits a customer node to a rate of its own, so din waits a 429
// out within the time its check has. When it cannot, that is an outage the
// relay retries, and is not remembered as a refusal.
func TestAdmit_OrgHostRateLimit(t *testing.T) {
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	var calls, busy atomic.Int32
	var proofs sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, used := proofs.LoadOrStore(r.Header.Get("DPoP"), true)
		assert.False(t, used, "each try has a proof of its own")
		if busy.Add(-1) >= 0 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"too many requests from this node","code":"too_many_requests"}`))
			return
		}
		_, _ = w.Write([]byte(`{"chain":["` + grant + `"]}`))
	}))
	defer srv.Close()
	f := newFixture(t)
	host := &OrgHost{BaseURL: srv.URL, Key: key, Identity: func(context.Context) (string, error) { return "din-token", nil }}
	f.admit.Authorizer = host

	busy.Store(1)
	_, err = f.admit.Admit(t.Context(), relay, []byte(f.signed(f.event(car)).json()))
	require.NoError(t, err, "waited out")
	assert.Equal(t, int32(2), calls.Load())

	calls.Store(0)
	busy.Store(1000)
	ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	_, err = host.Authorize(ctx, relay, car, []string{"telemetry:write"})
	require.ErrorIs(t, err, ErrUnavailable)
	assert.False(t, errorsAsRefusal(err))
	assert.Equal(t, int32(1), calls.Load(), "a wait that cannot fit is not started")

	_, err = f.admit.Admit(t.Context(), relay, []byte(f.signed(f.event("did:dimo:car2")).json()))
	require.ErrorIs(t, err, ErrUnavailable)
	assert.NotErrorIs(t, err, ErrForbidden)
	assert.Equal(t, int32(1+1+maxBusyRetries), calls.Load(), "and it gives up")
	busy.Store(0)
	_, err = f.admit.Admit(t.Context(), relay, []byte(f.signed(f.event("did:dimo:car2")).json()))
	assert.NoError(t, err, "nothing was remembered against the car")
}

// Every request to the org host takes a turn from the pace of all of din's
// calls, retries included, and checks refused together do not come back
// together.
func TestOrgHost_RetriesArePacedAndSpread(t *testing.T) {
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	var mu sync.Mutex
	var retried []time.Duration
	started := time.Now()
	seen := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req authorizeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		if !seen[req.Vehicle] {
			seen[req.Vehicle] = true
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		retried = append(retried, time.Since(started))
		_, _ = w.Write([]byte(`{"chain":["` + grant + `"]}`))
	}))
	defer srv.Close()
	var turns atomic.Int32
	host := &OrgHost{BaseURL: srv.URL, Key: key, Identity: func(context.Context) (string, error) { return "din-token", nil },
		Turn: func(context.Context) error { turns.Add(1); return nil }}
	const checks = 40
	var wg sync.WaitGroup
	for i := range checks {
		wg.Go(func() {
			_, err := host.Authorize(t.Context(), relay, fmt.Sprintf("did:dimo:car%d", i), []string{"telemetry:write"})
			assert.NoError(t, err)
		})
	}
	wg.Wait()
	assert.Equal(t, int32(checks), turns.Load())
	assert.GreaterOrEqual(t, slices.Min(retried), time.Second, "Retry-After is kept")
	assert.Greater(t, slices.Max(retried)-slices.Min(retried), 200*time.Millisecond)

	host.Turn = func(context.Context) error { return ErrUnavailable }
	mu.Lock()
	clear(seen)
	mu.Unlock()
	_, err = host.Authorize(t.Context(), relay, car, []string{"telemetry:write"})
	assert.ErrorIs(t, err, ErrUnavailable, "no turn, no retry")
}

// Whatever Retry-After the org host, or something in front of it, sends, the
// wait is from a second to a minute, and a check is never brought down by it.
func TestOrgHost_RetryAfterIsBounded(t *testing.T) {
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	for header, seconds := range map[string]int{
		"": 1, "0": 1, "-5": 1, "7": 7, " 7 ": 7, "60": 60, "61": 60, "1000000000000": 60,
		"9223372036854775807": 60, "99999999999999999999999": 60, "-99999999999999999999999": 1,
		"soon": 1, "1.5": 1, "Wed, 21 Oct 2065 07:28:00 GMT": 1,
	} {
		t.Run(header, func(t *testing.T) {
			t.Parallel()
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if calls.Add(1) == 1 {
					w.Header().Set("Retry-After", header)
					w.WriteHeader(http.StatusTooManyRequests)
					return
				}
				_, _ = w.Write([]byte(`{"chain":["` + grant + `"]}`))
			}))
			defer srv.Close()
			host := &OrgHost{BaseURL: srv.URL, Key: key, Identity: func(context.Context) (string, error) { return "din-token", nil }}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			started := time.Now()
			_, err := host.Authorize(ctx, relay, car, []string{"telemetry:write"})
			if seconds > 3 {
				assert.ErrorIs(t, err, ErrBusy)
				assert.Less(t, time.Since(started), time.Second, "a wait past the deadline is not started")
				return
			}
			assert.NoError(t, err)
			assert.GreaterOrEqual(t, time.Since(started), time.Second)
		})
	}
}

// The relay a retry is charged to is the one that sent the batch: it reaches
// the shared check, which outlives the request, and a check two requests wait
// on is retried, and charged, once.
func TestAdmit_RetryIsChargedToTheRelay(t *testing.T) {
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"chain":["` + grant + `"]}`))
	}))
	defer srv.Close()
	f := newFixture(t)
	never := rate.Every(time.Hour)
	p := NewPacer(never, 100, never, 10, 100)
	f.admit.Upstream = p
	f.admit.Authorizer = &OrgHost{BaseURL: srv.URL, Key: key, Turn: p.takeTurn,
		Identity: func(context.Context) (string, error) { return "din-token", nil }}
	joined := make(chan struct{}, 2)
	f.admit.waiting = func() { joined <- struct{}{} }
	body := []byte(f.signed(f.event(car)).json())

	leaderCtx, leave := context.WithCancel(t.Context())
	leader, follower := make(chan error, 1), make(chan error, 1)
	go func() { _, err := f.admit.Admit(leaderCtx, relay, body); leader <- err }()
	<-joined
	go func() { _, err := f.admit.Admit(t.Context(), relay, body); follower <- err }()
	<-joined
	leave()
	assert.Error(t, <-leader)
	require.NoError(t, <-follower)
	assert.Equal(t, int32(2), calls.Load())
	assert.InDelta(t, 10-3, p.sources.get(relay).Tokens(), 0.1, "one for each request that asked, and one for the retry")
	assert.InDelta(t, 100-2, p.global.Tokens(), 0.1, "one for each call")
	assert.Equal(t, 1, p.sources.len(), "nobody else is charged")
}

// A relay the org host keeps limiting pays for its retries out of its own share
// of the pace, so another relay's checks go through as if it were not there.
func TestAdmit_LimitedRelayDoesNotSlowAnother(t *testing.T) {
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	const relayB = "did:dimo:relayb"
	var limited, granted atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req authorizeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Caller == relay {
			limited.Add(1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		granted.Add(1)
		_, _ = w.Write([]byte(`{"chain":["` + grant + `"]}`))
	}))
	defer srv.Close()
	// All together 50 a second, one at a time; a relay 5, after a burst of 100.
	p := NewPacer(50, 1, 5, 100, 100)
	a := &Admitter{Upstream: p, Authorizer: &OrgHost{
		BaseURL: srv.URL, Key: key, Turn: p.takeTurn,
		Identity: func(context.Context) (string, error) { return "din-token", nil },
	}}
	ctxA, cancel := context.WithCancel(withSource(t.Context(), relay))
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	const checks = 100
	begun := time.Now()
	for i := range checks {
		wg.Go(func() {
			_, _ = a.authorize(ctxA, relay, fmt.Sprintf("did:dimo:a%d", i), "telemetry:write")
		})
	}
	// Every first try is through, two seconds of the pace; what is left is
	// retries.
	require.Eventually(t, func() bool { return limited.Load() >= checks }, 10*time.Second, 5*time.Millisecond)
	started := time.Now()
	var slowest time.Duration
	for i := range 20 {
		asked := time.Now()
		_, err := a.authorize(withSource(t.Context(), relayB), relayB, fmt.Sprintf("did:dimo:b%d", i), "telemetry:write")
		require.NoError(t, err)
		slowest = max(slowest, time.Since(asked))
	}
	took := time.Since(started)
	assert.Less(t, took, time.Second, "20 checks at 50 a second")
	// The limited relay's share refills to about ten turns while its first
	// tries go through: 200 ms of the pace, once.
	assert.Less(t, slowest, 400*time.Millisecond)
	assert.LessOrEqual(t, float64(limited.Load()), checks+5*time.Since(begun).Seconds()+3, "past its burst the limited relay asks at its own rate, retries included")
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
			assert.Zero(t, f.grants.count(), "a bad time is refused before the host is asked")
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
	assert.Zero(t, f.grants.count())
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
	assert.Zero(t, f.grants.count())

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
		// A proxy in front of the directory refusing din is not the relay's fault.
		{status: http.StatusUnauthorized, want: ErrUnavailable},
		{status: http.StatusForbidden, want: ErrUnavailable},
		{status: http.StatusProxyAuthRequired, want: ErrUnavailable},
		{hang: true, want: ErrUnavailable},
	} {
		t.Run(fmt.Sprintf("%d hang=%v", tc.status, tc.hang), func(t *testing.T) {
			f := newFixture(t)
			dir := newDirectory(t, nil)
			dir.status.Store(int32(tc.status))
			dir.hang.Store(tc.hang)
			f.admit.Keys = NewKeyCache(client.New(dir.srv.URL), time.Minute, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			_, err := f.admit.Admit(ctx, relay, []byte(f.signed(f.event(car)).json()))
			require.ErrorIs(t, err, tc.want)
			other := ErrForbidden
			if errors.Is(tc.want, ErrForbidden) {
				other = ErrUnavailable
			}
			assert.NotErrorIs(t, err, other)
			assert.Zero(t, f.grants.count())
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

// latencyOrgHost is an org host that answers a grant for every vehicle after
// a delay, and records how many calls ran at once.
type latencyOrgHost struct {
	srv             *httptest.Server
	calls, inflight atomic.Int32
	mu              sync.Mutex
	maxInflight     int32
	vehicles        map[string]int
}

func newLatencyOrgHost(t *testing.T, latency time.Duration) *latencyOrgHost {
	t.Helper()
	h := &latencyOrgHost{vehicles: map[string]int{}}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := h.inflight.Add(1)
		defer h.inflight.Add(-1)
		h.calls.Add(1)
		var req authorizeRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		h.mu.Lock()
		h.maxInflight = max(h.maxInflight, n)
		h.vehicles[req.Vehicle]++
		h.mu.Unlock()
		time.Sleep(latency)
		_, _ = w.Write([]byte(`{"chain":["` + grant + `"]}`))
	}))
	t.Cleanup(h.srv.Close)
	return h
}

// A batch about 1000 distinct vehicles is checked DefaultConcurrency at a
// time, never more, each vehicle asked once, so it takes well under the
// serial time (1000 x latency).
func TestAdmit_DistinctVehiclesRunConcurrently(t *testing.T) {
	const latency = 5 * time.Millisecond
	f := newFixture(t)
	host := newLatencyOrgHost(t, latency)
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	f.admit.Authorizer = &OrgHost{BaseURL: host.srv.URL, Key: key, Identity: func(context.Context) (string, error) { return "din-token", nil }}
	parts := make([]string, DefaultMaxEvents)
	for i := range parts {
		parts[i] = f.signed(f.event(fmt.Sprintf("did:dimo:car%d", i))).json()
	}

	start := time.Now()
	events, err := f.admit.Admit(context.Background(), relay, []byte("["+strings.Join(parts, ",")+"]"))
	elapsed := time.Since(start)
	require.NoError(t, err)
	assert.Len(t, events, DefaultMaxEvents)
	assert.Equal(t, int32(DefaultMaxEvents), host.calls.Load(), "each vehicle is asked once")
	assert.Equal(t, int32(DefaultConcurrency), host.maxInflight, "the checks run DefaultConcurrency at once, never more")
	assert.Less(t, elapsed, DefaultMaxEvents*latency, "faster than one at a time")
	t.Logf("1000 distinct vehicles admitted in %s, at most %d calls at once", elapsed, host.maxInflight)
}

// Events naming the same vehicle share one grant check.
func TestAdmit_RepeatedVehicleAskedOnce(t *testing.T) {
	f := newFixture(t)
	host := newLatencyOrgHost(t, 0)
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	f.admit.Authorizer = &OrgHost{BaseURL: host.srv.URL, Key: key, Identity: func(context.Context) (string, error) { return "din-token", nil }}
	parts := make([]string, 50)
	for i := range parts {
		parts[i] = f.signed(f.event(fmt.Sprintf("did:dimo:car%d", i%5))).json()
	}
	events, err := f.admit.Admit(context.Background(), relay, []byte("["+strings.Join(parts, ",")+"]"))
	require.NoError(t, err)
	assert.Equal(t, int32(5), host.calls.Load())
	for _, ev := range events {
		assert.Equal(t, grant, ev.Extras[GrantAttr])
	}
}

// producerDirectory serves a document for any DID, listing <did>#signing
// with pub, after a delay, and records how many reads ran at once.
type producerDirectory struct {
	srv            *httptest.Server
	gets, inflight atomic.Int32
	mu             sync.Mutex
	maxInflight    int32
}

func newProducerDirectory(t *testing.T, latency time.Duration, pubs map[string]*ecdsa.PublicKey) *producerDirectory {
	t.Helper()
	d := &producerDirectory{}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := d.inflight.Add(1)
		defer d.inflight.Add(-1)
		d.gets.Add(1)
		d.mu.Lock()
		d.maxInflight = max(d.maxInflight, n)
		d.mu.Unlock()
		time.Sleep(latency)
		id := strings.TrimPrefix(r.URL.Path, "/")
		pub := pubs[id]
		if pub == nil {
			pub = pubs["*"]
		}
		k, err := didkey.FromECDSA(pub)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "verificationMethod": []map[string]string{
			{"id": id + "#signing", "type": "Multikey", "controller": id, "publicKeyMultibase": k.Multibase()},
		}})
	}))
	t.Cleanup(d.srv.Close)
	return d
}

// A batch whose events carry 1000 distinct DID producers resolves each once,
// DefaultConcurrency at a time, never more.
func TestAdmit_DistinctProducersRunConcurrently(t *testing.T) {
	const latency = 5 * time.Millisecond
	f := newFixture(t)
	producerKey := newKey(t)
	dir := newProducerDirectory(t, latency, map[string]*ecdsa.PublicKey{relay: &f.relayKey.PublicKey, "*": &producerKey.PublicKey})
	f.admit.Keys = NewKeyCache(client.New(dir.srv.URL), time.Minute, nil)
	parts := make([]string, DefaultMaxEvents)
	for i := range parts {
		producer := fmt.Sprintf("did:dimo:producer%d", i)
		e := f.event(car)
		e.hdr.Producer = producer
		for _, s := range []struct {
			signer provenance.Signer
			attr   string
		}{
			{f.relay, provenance.SourceSignatureAttr},
			{provenance.Signer{Key: producerKey, KID: producer + "#signing"}, provenance.ProducerSignatureAttr},
		} {
			jws, err := s.signer.Sign(e.hdr, []byte(data))
			require.NoError(t, err)
			e.extra[s.attr] = jws
		}
		parts[i] = e.json()
	}

	start := time.Now()
	_, err := f.admit.Admit(context.Background(), relay, []byte("["+strings.Join(parts, ",")+"]"))
	elapsed := time.Since(start)
	require.NoError(t, err)
	assert.Equal(t, int32(DefaultMaxEvents+1), dir.gets.Load(), "each producer and the relay resolved once")
	assert.Equal(t, int32(DefaultConcurrency), dir.maxInflight, "the reads run DefaultConcurrency at once, never more")
	assert.Less(t, elapsed, (DefaultMaxEvents+1)*latency, "faster than one at a time")
	t.Logf("1000 distinct producers admitted in %s, at most %d reads at once", elapsed, dir.maxInflight)
}

// orderedRefusals refuses car3 slowly and car7 at once.
type orderedRefusals struct{}

func (orderedRefusals) Authorize(_ context.Context, _, vehicle string, _ []string) (string, error) {
	switch vehicle {
	case "did:dimo:car3":
		time.Sleep(50 * time.Millisecond)
		return "", &Refusal{Code: "not_covered", Message: "slow"}
	case "did:dimo:car7":
		return "", &Refusal{Code: "not_covered", Message: "fast"}
	}
	return grant, nil
}

// With checks running concurrently, the error still names the first failing
// event by event order, not the first to fail in time; a bad signature later
// in the batch does not hide an earlier refused grant.
func TestAdmit_FirstFailureByEventOrder(t *testing.T) {
	f := newFixture(t)
	f.admit.Authorizer = orderedRefusals{}
	parts := make([]string, 10)
	for i := range parts {
		parts[i] = f.signed(f.event(fmt.Sprintf("did:dimo:car%d", i))).json()
	}
	bad := f.event("did:dimo:car9")
	bad = f.signed(bad)
	bad.hdr.ID = "evt-unsigned" // no longer matches its signatures
	parts[9] = bad.json()
	for range 5 {
		_, err := f.admit.Admit(context.Background(), relay, []byte("["+strings.Join(parts, ",")+"]"))
		require.ErrorIs(t, err, ErrForbidden)
		assert.Contains(t, err.Error(), "event 3 (evt-did:dimo:car3)")
	}
}

// Grant answers expire within 10% of the TTL either way, not in lockstep.
func TestAdmit_GrantExpiryJittered(t *testing.T) {
	f := newFixture(t)
	parts := make([]string, 200)
	for i := range parts {
		v := fmt.Sprintf("did:dimo:car%d", i)
		f.grants.held[v] = grant
		parts[i] = f.signed(f.event(v)).json()
	}
	_, err := f.admit.Admit(context.Background(), relay, []byte("["+strings.Join(parts, ",")+"]"))
	require.NoError(t, err)
	distinct := map[time.Time]bool{}
	for _, c := range f.admit.cache {
		ttl := c.until.Sub(f.now)
		assert.GreaterOrEqual(t, ttl, 54*time.Second)
		assert.LessOrEqual(t, ttl, 66*time.Second)
		distinct[c.until] = true
	}
	assert.Greater(t, len(distinct), 100, "expiries are spread, not equal")
	for range 10_000 {
		d := jittered(time.Minute)
		require.True(t, d >= 54*time.Second && d <= 66*time.Second, d)
	}
}

// The upstream limiter is the Admitter's, shared by every request: two
// concurrent batches of 10 distinct vehicles at 50/s with a burst of 1 take
// at least 19/50 s together, where a limiter per request would let them
// finish in 9/50 s.
func TestAdmit_UpstreamLimiterSharedAcrossRequests(t *testing.T) {
	f := newFixture(t)
	f.admit.Upstream = NewPacer(50, 1, 1000, 1000, 100)
	bodies := make([][]byte, 2)
	for r := range bodies {
		parts := make([]string, 10)
		for i := range parts {
			v := fmt.Sprintf("did:dimo:r%dcar%d", r, i)
			f.grants.held[v] = grant
			parts[i] = f.signed(f.event(v)).json()
		}
		bodies[r] = []byte("[" + strings.Join(parts, ",") + "]")
	}
	start := time.Now()
	errs := make(chan error, len(bodies))
	for _, body := range bodies {
		go func() {
			_, err := f.admit.Admit(context.Background(), relay, body)
			errs <- err
		}()
	}
	for range bodies {
		require.NoError(t, <-errs)
	}
	elapsed := time.Since(start)
	assert.Equal(t, 20, f.grants.count())
	assert.GreaterOrEqual(t, elapsed, 370*time.Millisecond, "20 calls through one 50/s limiter")
}

// A wait for the global turn that would outlast its bound is an outage (503),
// and the answers already fetched stay cached for the retry.
func TestAdmit_UpstreamLimiterDeadlineIsUnavailable(t *testing.T) {
	f := newFixture(t)
	f.admit.Upstream = NewPacer(rate.Every(time.Hour), 1, 1000, 1000, 100)
	f.admit.Concurrency = 1
	parts := make([]string, 3)
	for i := range parts {
		v := fmt.Sprintf("did:dimo:car%d", i)
		f.grants.held[v] = grant
		parts[i] = f.signed(f.event(v)).json()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := f.admit.Admit(ctx, relay, []byte("["+strings.Join(parts, ",")+"]"))
	require.ErrorIs(t, err, ErrUnavailable)
	assert.Contains(t, err.Error(), "event 1 ")
	assert.Equal(t, 1, f.grants.count())
	assert.Contains(t, f.admit.cache, cacheKey{relay, "did:dimo:car0", "telemetry:write"}, "the answer fetched stays cached")
}

// allGrants grants every (source, vehicle), counting calls per source.
type allGrants struct {
	mu    sync.Mutex
	calls map[string]int
}

func (g *allGrants) Authorize(_ context.Context, source, _ string, _ []string) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.calls == nil {
		g.calls = map[string]int{}
	}
	g.calls[source]++
	return grant, nil
}

// fromRelay is a batch from source, signed by key under source#signing,
// about n distinct vehicles named with prefix.
func (f *fixture) fromRelay(source string, key *ecdsa.PrivateKey, prefix string, n int) []byte {
	signer := provenance.Signer{Key: key, KID: source + "#signing"}
	parts := make([]string, n)
	for i := range parts {
		e := f.event(fmt.Sprintf("did:dimo:%s%d", prefix, i))
		e.hdr.Source, e.hdr.Producer = source, source
		jws, err := signer.Sign(e.hdr, []byte(data))
		require.NoError(f.t, err)
		e.extra[provenance.SourceSignatureAttr] = jws
		parts[i] = e.json()
	}
	return []byte("[" + strings.Join(parts, ",") + "]")
}

// A relay that has spent its share of the upstream pace waits on it alone:
// another relay's batch goes through at the global pace meanwhile.
func TestAdmit_PerSourcePaceIsolatesRelays(t *testing.T) {
	f := newFixture(t)
	const relayB = "did:dimo:relayb"
	keyB := newKey(t)
	f.admit.Keys = keys{relay + "#signing": &f.relayKey.PublicKey, relayB + "#signing": &keyB.PublicKey}
	g := &allGrants{}
	f.admit.Authorizer = g
	// Global pace ample; each relay 20/s with a burst of 5.
	f.admit.Upstream = NewPacer(10_000, 10_000, 20, 5, 100)

	bodyA := f.fromRelay(relay, f.relayKey, "a", 25) // 20 past its burst: ~1 s
	bodyB := f.fromRelay(relayB, keyB, "b", 5)       // within its burst
	doneA := make(chan error, 1)
	startA := time.Now()
	go func() {
		_, err := f.admit.Admit(context.Background(), relay, bodyA)
		doneA <- err
	}()
	time.Sleep(50 * time.Millisecond) // A has spent its burst and is waiting

	startB := time.Now()
	_, err := f.admit.Admit(context.Background(), relayB, bodyB)
	require.NoError(t, err)
	elapsedB := time.Since(startB)
	select {
	case err := <-doneA:
		t.Fatalf("relay A finished before relay B was admitted (err %v): its share did not hold it back", err)
	default:
	}
	require.NoError(t, <-doneA)
	elapsedA := time.Since(startA)
	assert.Less(t, elapsedB, 200*time.Millisecond, "relay B is not held behind relay A")
	assert.GreaterOrEqual(t, elapsedA, 900*time.Millisecond, "relay A is paced at 20/s past its burst")
	assert.Equal(t, 25, g.calls[relay])
	assert.Equal(t, 5, g.calls[relayB])
}

// countingGrants grants every check and counts them.
type countingGrants struct{ calls atomic.Int32 }

func (g *countingGrants) Authorize(context.Context, string, string, []string) (string, error) {
	g.calls.Add(1)
	return grant, nil
}

// A shared grant check whose leader gives up while it waits on the pace
// still answers the follower that is waiting for it.
func TestAdmit_LeaderLeavingDoesNotFailFollower(t *testing.T) {
	f := newFixture(t)
	g := &countingGrants{}
	f.admit.Authorizer = g
	p := NewPacer(rate.Every(300*time.Millisecond), 1, 1000, 1000, 100)
	require.True(t, p.global.Allow(), "spend the burst: the next call waits ~300 ms")
	f.admit.Upstream = p
	joined := make(chan struct{}, 2)
	f.admit.waiting = func() { joined <- struct{}{} }
	body := []byte(f.signed(f.event(car)).json())

	leaderCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	leader := make(chan error, 1)
	go func() {
		_, err := f.admit.Admit(leaderCtx, relay, body)
		leader <- err
	}()
	<-joined
	follower := make(chan error, 1)
	go func() {
		_, err := f.admit.Admit(context.Background(), relay, body)
		follower <- err
	}()
	<-joined
	assert.ErrorIs(t, <-leader, context.DeadlineExceeded, "the leader returns at its own deadline")
	require.NoError(t, <-follower, "the follower gets the shared answer")
	assert.Equal(t, int32(1), g.calls.Load())
}

// The per-source limiters are bounded.
func TestPacer_SourcesBounded(t *testing.T) {
	p := NewPacer(10_000, 10_000, 1, 1, 4)
	for i := range 10 {
		ctx := withSource(context.Background(), fmt.Sprintf("did:dimo:relay%d", i))
		require.NoError(t, p.takeShare(ctx))
		assert.LessOrEqual(t, p.sources.len(), 4)
	}
}

// deadlineGrants grants every check and records how long the call had left.
type deadlineGrants struct {
	left        time.Duration
	hasDeadline bool
}

func (g *deadlineGrants) Authorize(ctx context.Context, _, _ string, _ []string) (string, error) {
	var dl time.Time
	dl, g.hasDeadline = ctx.Deadline()
	g.left = time.Until(dl)
	return grant, nil
}

// An org host check that waits for its global turn still gets its full
// timeout once the wait ends.
func TestAdmit_GrantCheckGetsFullTimeoutAfterPaceWait(t *testing.T) {
	f := newFixture(t)
	g := &deadlineGrants{}
	f.admit.Authorizer = g
	p := NewPacer(rate.Every(300*time.Millisecond), 1, 1000, 1000, 100)
	require.True(t, p.global.Allow(), "spend the burst: the check waits ~300 ms")
	f.admit.Upstream = p
	start := time.Now()
	_, err := f.admit.Admit(context.Background(), relay, []byte(f.signed(f.event(car)).json()))
	require.NoError(t, err)
	assert.GreaterOrEqual(t, time.Since(start), 250*time.Millisecond, "the check waited for its global turn")
	require.True(t, g.hasDeadline)
	assert.Greater(t, g.left, grantReadTimeout-100*time.Millisecond, "the check's timeout starts after the wait")
}

// A relay whose share is spent fails on its own context before it reaches
// the org host, and its answers already fetched stay cached.
func TestAdmit_SpentShareFailsOnlyItsCaller(t *testing.T) {
	f := newFixture(t)
	g := &allGrants{}
	f.admit.Authorizer = g
	const relayA = "did:dimo:relaya"
	keyA := newKey(t)
	f.admit.Keys = keys{relay + "#signing": &f.relayKey.PublicKey, relayA + "#signing": &keyA.PublicKey}
	f.admit.Upstream = NewPacer(10_000, 10_000, rate.Every(time.Hour), 1, 100)
	f.admit.Concurrency = 1

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err := f.admit.Admit(ctx, relayA, f.fromRelay(relayA, keyA, "a", 2))
	require.ErrorIs(t, err, ErrUnavailable)
	assert.Contains(t, err.Error(), "event 1 ")
	assert.Contains(t, err.Error(), relayA, "the error names the relay whose share ran out")
	_, err = f.admit.Admit(ctx, relay, f.fromRelay(relay, f.relayKey, "b", 1))
	require.NoError(t, err, "another relay's share is its own")
	assert.Equal(t, map[string]int{relayA: 1, relay: 1}, g.calls)
}

// The relay is charged for the events it sent once they parse and before any
// check, so a request over its event budget costs no directory or org host
// call, and a request over the batch cap is refused before it is charged.
func TestAdmit_ChargesParsedEventsBeforeAnyCall(t *testing.T) {
	f := newFixture(t)
	good := f.signed(f.event(car)).json()
	body := []byte("[" + good + "," + good + "]")

	var charged []int
	ctx := WithCharge(context.Background(), func(n int) error {
		charged = append(charged, n)
		return nil
	})
	_, err := f.admit.Admit(ctx, relay, body)
	require.NoError(t, err)
	assert.Equal(t, []int{2}, charged)

	f.grants.calls = 0
	deny := &RateLimitedError{RetryAfter: 3 * time.Second}
	ctx = WithCharge(context.Background(), func(int) error { return deny })
	_, err = f.admit.Admit(ctx, relay, body)
	require.ErrorIs(t, err, ErrRateLimited)
	var limited *RateLimitedError
	require.ErrorAs(t, err, &limited)
	assert.Equal(t, 3*time.Second, limited.RetryAfter)
	assert.Zero(t, f.grants.count(), "a limited request asks the org host nothing")

	charged = nil
	ctx = WithCharge(context.Background(), func(n int) error { charged = append(charged, n); return nil })
	_, err = f.admit.Admit(ctx, relay, []byte("[]"))
	assert.ErrorIs(t, err, convert.ErrValidation)
	assert.Empty(t, charged, "a body that does not parse costs the relay nothing")
}
