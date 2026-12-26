package taggrant

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	caller     = "did:web:driver.example"
	app        = "did:web:app.example"
	carIn      = "did:dimo:carIn"
	carLeft    = "did:dimo:carLeft"
	carOut     = "did:dimo:carOut"
	tagWest    = "at://did:web:fleet.example/network.dimo.org.tag/west"
	delegation = "at://did:web:fleet.example/network.dimo.delegation/3lf2"
)

func ts(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return &t
}

func era(n uint64) *uint64 { return &n }

var (
	sinceJoin = tokenclaims.Windows{{Start: ts("2026-01-02T00:00:00Z")}}
	untilLeft = tokenclaims.Windows{{Start: ts("2026-01-02T00:00:00Z"), End: ts("2026-06-01T00:00:00Z")}}
)

// tagToken is a token whose only grant is a tag grant with abilities.
func tagToken(abilities ...string) *tokenclaims.Token {
	tok := &tokenclaims.Token{Grants: []tokenclaims.Grant{
		{Tag: tagWest, Delegation: delegation, Client: app, Abilities: abilities},
	}}
	tok.Subject = caller
	return tok
}

// fakeHost is an Asker answering from a table: a vehicle's coverage, or the
// error set for it. It counts the questions.
type fakeHost struct {
	mu        sync.Mutex
	coverage  map[string]*Coverage
	failures  map[string]error
	down      error
	asked     []VehicleRequest
	tagAsked  []TagRequest
	page      *TagPage
	pageErr   error
	asksTotal atomic.Int64
	// hold, when set, blocks every question until it is closed.
	hold chan struct{}
}

func (f *fakeHost) Vehicle(_ context.Context, req VehicleRequest) (*Coverage, error) {
	f.asksTotal.Add(1)
	if f.hold != nil {
		<-f.hold
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, req)
	if f.down != nil {
		return nil, f.down
	}
	if err := f.failures[req.Vehicle]; err != nil {
		return nil, err
	}
	if cov := f.coverage[req.Vehicle]; cov != nil {
		return cov, nil
	}
	return nil, &Refusal{Status: 403, Code: "not_covered", Message: "the delegation does not cover the vehicle"}
}

func (f *fakeHost) Tag(_ context.Context, req TagRequest) (*TagPage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tagAsked = append(f.tagAsked, req)
	return f.page, f.pageErr
}

func (f *fakeHost) set(vehicle string, cov *Coverage) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cov == nil {
		delete(f.coverage, vehicle)
		return
	}
	f.coverage[vehicle] = cov
}

func (f *fakeHost) asks() int { return int(f.asksTotal.Load()) }

// clock is a settable time.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTest(host *fakeHost) (*Resolver, *clock) {
	if host.coverage == nil {
		host.coverage = map[string]*Coverage{}
	}
	c := &clock{t: *ts("2026-12-01T00:00:00Z")}
	r := NewResolver(host, Config{}, nil)
	r.SetClock(c.now)
	return r, c
}

func TestResolve(t *testing.T) {
	telemetry, location, raw := tokenclaims.AbilityTelemetryRead, tokenclaims.AbilityLocationPrecise, tokenclaims.AbilityRawRead
	attestations := &tokenclaims.EventScope{Types: []string{"dimo.attestation"}}
	chain := []string{delegation, "at://did:web:fleet.example/network.dimo.delegation/root"}

	tests := []struct {
		name    string
		tok     *tokenclaims.Token
		subject string
		cov     *Coverage
		fail    error
		// want is the grants for the subject in the result; nil means the
		// token comes back unchanged.
		want []tokenclaims.Grant
	}{
		{
			name: "a vehicle in the tag resolves to grants with the host's windows",
			tok:  tagToken(telemetry, location), subject: carIn,
			cov: &Coverage{Vehicle: carIn, Chain: chain, Era: era(0), Historical: map[string]tokenclaims.Windows{
				telemetry: sinceJoin, location: sinceJoin,
			}},
			want: []tokenclaims.Grant{{Subject: carIn, Abilities: []string{location, telemetry}, Windows: sinceJoin, Chain: chain, Era: era(0)}},
		},
		{
			name: "a vehicle that left with a leave date gets a closed window",
			tok:  tagToken(telemetry), subject: carLeft,
			cov:  &Coverage{Vehicle: carLeft, Era: era(3), Historical: map[string]tokenclaims.Windows{telemetry: untilLeft}},
			want: []tokenclaims.Grant{{Subject: carLeft, Abilities: []string{telemetry}, Windows: untilLeft, Era: era(3)}},
		},
		{
			name: "a vehicle outside the tag resolves to nothing",
			tok:  tagToken(telemetry), subject: carOut,
		},
		{
			name: "a revoked delegation resolves to nothing",
			tok:  tagToken(telemetry), subject: carIn,
			fail: &Refusal{Status: 403, Code: "revoked", Message: "the delegation was revoked"},
		},
		{
			name: "a delegation the host does not hold resolves to nothing",
			tok:  tagToken(telemetry), subject: carIn,
			fail: &Refusal{Status: 404, Code: "not_found", Message: "no such record"},
		},
		{
			name: "a partial answer gives only the abilities it holds",
			tok:  tagToken(telemetry, location), subject: carIn,
			cov:  &Coverage{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{telemetry: sinceJoin}},
			want: []tokenclaims.Grant{{Subject: carIn, Abilities: []string{telemetry}, Windows: sinceJoin}},
		},
		{
			name: "abilities with different windows become separate grants",
			tok:  tagToken(telemetry, location), subject: carIn,
			cov: &Coverage{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{
				telemetry: sinceJoin, location: untilLeft,
			}},
			want: []tokenclaims.Grant{
				{Subject: carIn, Abilities: []string{location}, Windows: untilLeft},
				{Subject: carIn, Abilities: []string{telemetry}, Windows: sinceJoin},
			},
		},
		{
			name: "an ability the tag grant does not list is not believed",
			tok:  tagToken(telemetry), subject: carIn,
			cov: &Coverage{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{
				telemetry: sinceJoin, location: sinceJoin, raw: sinceJoin,
			}},
			want: []tokenclaims.Grant{{Subject: carIn, Abilities: []string{telemetry}, Windows: sinceJoin}},
		},
		{
			name: "only abilities the tag grant does not list: nothing",
			tok:  tagToken(telemetry), subject: carIn,
			cov: &Coverage{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{location: sinceJoin}},
		},
		{
			name: "live abilities are dropped",
			tok:  tagToken(telemetry), subject: carIn,
			cov: &Coverage{Vehicle: carIn, Live: []string{tokenclaims.AbilityCommandUnlock},
				Historical: map[string]tokenclaims.Windows{telemetry: sinceJoin}},
			want: []tokenclaims.Grant{{Subject: carIn, Abilities: []string{telemetry}, Windows: sinceJoin}},
		},
		{
			name: "only live abilities: nothing",
			tok:  tagToken(telemetry), subject: carIn,
			cov: &Coverage{Vehicle: carIn, Live: []string{tokenclaims.AbilityCommandUnlock}},
		},
		{
			name: "an ability with no window left is left out",
			tok:  tagToken(telemetry), subject: carIn,
			cov: &Coverage{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{telemetry: {}}},
		},
		{
			name: "an event scope beside abilities that read cloud events is carried",
			tok:  tagToken(raw), subject: carIn,
			cov:  &Coverage{Vehicle: carIn, Events: attestations, Historical: map[string]tokenclaims.Windows{raw: sinceJoin}},
			want: []tokenclaims.Grant{{Subject: carIn, Abilities: []string{raw}, Windows: sinceJoin, Events: attestations}},
		},
		{
			name: "an event scope beside an ability it cannot narrow: the answer is ignored",
			tok:  tagToken(raw, telemetry), subject: carIn,
			cov: &Coverage{Vehicle: carIn, Events: attestations, Historical: map[string]tokenclaims.Windows{
				raw: sinceJoin, telemetry: sinceJoin,
			}},
		},
		{
			name: "an event scope that restricts nothing: the answer is ignored",
			tok:  tagToken(raw), subject: carIn,
			cov: &Coverage{Vehicle: carIn, Events: &tokenclaims.EventScope{}, Historical: map[string]tokenclaims.Windows{raw: sinceJoin}},
		},
		{
			name: "an answer about another vehicle is ignored",
			tok:  tagToken(telemetry), subject: carIn,
			cov: &Coverage{Vehicle: carOut, Historical: map[string]tokenclaims.Windows{telemetry: sinceJoin}},
		},
		{
			name: "windows that are not well formed: the answer is ignored",
			tok:  tagToken(telemetry), subject: carIn,
			cov: &Coverage{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{
				telemetry: {{Start: ts("2026-06-01T00:00:00Z"), End: ts("2026-01-01T00:00:00Z")}},
			}},
		},
		{
			name: "a subject that is no DID is not asked about",
			tok:  tagToken(telemetry), subject: "carIn",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host := &fakeHost{failures: map[string]error{}}
			r, _ := newTest(host)
			if tt.cov != nil {
				host.coverage[tt.subject] = tt.cov
			}
			if tt.fail != nil {
				host.failures[tt.subject] = tt.fail
			}
			before := *tt.tok
			beforeGrants := append([]tokenclaims.Grant{}, tt.tok.Grants...)

			out, err := r.Resolve(context.Background(), tt.tok, tt.subject)
			require.NoError(t, err)
			assert.Equal(t, beforeGrants, tt.tok.Grants, "the token must not be modified")
			assert.Equal(t, before.Subject, tt.tok.Subject)
			if tt.want == nil {
				assert.Same(t, tt.tok, out, "a token that gains nothing comes back as it is")
				assert.False(t, out.Covers(tt.subject))
				return
			}
			require.NotSame(t, tt.tok, out)
			assert.Equal(t, tt.want, out.Grants)
			assert.Equal(t, caller, out.Subject)
			assert.Empty(t, out.TagGrants(), "the copy holds grants for single vehicles only")
		})
	}
}

// What the host is asked: the token's sub, the grant's delegation, client and
// abilities, and the subject.
func TestResolveAsksAsTheCaller(t *testing.T) {
	host := &fakeHost{}
	r, _ := newTest(host)
	tok := tagToken(tokenclaims.AbilityTelemetryRead, tokenclaims.AbilityLocationPrecise)
	_, err := r.Resolve(context.Background(), tok, carIn)
	require.NoError(t, err)
	require.Len(t, host.asked, 1)
	assert.Equal(t, VehicleRequest{
		Delegation: delegation, Caller: caller, Client: app, Vehicle: carIn,
		Abilities: []string{tokenclaims.AbilityLocationPrecise, tokenclaims.AbilityTelemetryRead},
	}, host.asked[0])
}

// A resolved copy passes the token's own structural checks.
func TestResolvedTokenValidates(t *testing.T) {
	host := &fakeHost{}
	r, _ := newTest(host)
	host.coverage[carIn] = &Coverage{Vehicle: carIn, Era: era(1), Historical: map[string]tokenclaims.Windows{
		tokenclaims.AbilityTelemetryRead: sinceJoin, tokenclaims.AbilityRawRead: untilLeft,
	}}
	tok := tagToken(tokenclaims.AbilityTelemetryRead, tokenclaims.AbilityRawRead)
	tok.ExpiresAt = tokenExpiry()
	tok.Confirmation = &tokenclaims.Confirmation{JKT: "thumb"}
	tok.Grants = append(tok.Grants, tokenclaims.Grant{Subject: carOut, Abilities: []string{tokenclaims.AbilityTelemetryRead}, Windows: sinceJoin})
	require.NoError(t, tok.Validate())

	out, err := r.Resolve(context.Background(), tok, carIn)
	require.NoError(t, err)
	require.NoError(t, out.Validate())
	assert.True(t, out.Covers(carOut), "grants for other vehicles are kept")
	ws, ok := out.Holds(carIn, tokenclaims.AbilityRawRead)
	require.True(t, ok)
	assert.Equal(t, untilLeft, ws)
}

func TestResolveLeavesPerVehicleTokensAlone(t *testing.T) {
	perVehicle := tokenclaims.Grant{Subject: carIn, Abilities: []string{tokenclaims.AbilityTelemetryRead}, Windows: untilLeft}
	tests := []struct {
		name    string
		tok     *tokenclaims.Token
		subject string
	}{
		{"a per-vehicle token, its own subject", &tokenclaims.Token{Grants: []tokenclaims.Grant{perVehicle}}, carIn},
		{"a per-vehicle token, another subject", &tokenclaims.Token{Grants: []tokenclaims.Grant{perVehicle}}, carOut},
		{"a grant for the subject beside a tag grant", &tokenclaims.Token{Grants: []tokenclaims.Grant{
			perVehicle, {Tag: tagWest, Delegation: delegation, Abilities: []string{tokenclaims.AbilityLocationPrecise}},
		}}, carIn},
		{"no token", nil, carIn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host := &fakeHost{}
			r, _ := newTest(host)
			host.coverage[tt.subject] = &Coverage{Vehicle: tt.subject, Historical: map[string]tokenclaims.Windows{
				tokenclaims.AbilityLocationPrecise: sinceJoin,
			}}
			out, err := r.Resolve(context.Background(), tt.tok, tt.subject)
			require.NoError(t, err)
			assert.Same(t, tt.tok, out)
			assert.Zero(t, host.asks(), "nothing is asked")
		})
	}
}

func TestResolveReusesAnAnswerWithinItsTTL(t *testing.T) {
	host := &fakeHost{}
	r, c := newTest(host)
	tok := tagToken(tokenclaims.AbilityTelemetryRead)
	host.coverage[carIn] = &Coverage{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{tokenclaims.AbilityTelemetryRead: sinceJoin}}

	for range 3 {
		out, err := r.Resolve(context.Background(), tok, carIn)
		require.NoError(t, err)
		assert.True(t, out.Covers(carIn))
		c.advance(3 * time.Second)
	}
	assert.Equal(t, 1, host.asks(), "9 seconds in, the first answer still stands")

	c.advance(time.Second)
	_, err := r.Resolve(context.Background(), tok, carIn)
	require.NoError(t, err)
	assert.Equal(t, 2, host.asks(), "at the TTL the host is asked again")

	// Another caller, client or set of abilities is another question.
	other := tagToken(tokenclaims.AbilityTelemetryRead)
	other.Subject = "did:web:other.example"
	_, err = r.Resolve(context.Background(), other, carIn)
	require.NoError(t, err)
	assert.Equal(t, 3, host.asks())
	_, err = r.Resolve(context.Background(), tagToken(tokenclaims.AbilityTelemetryRead, tokenclaims.AbilityLocationPrecise), carIn)
	require.NoError(t, err)
	assert.Equal(t, 4, host.asks())
}

func TestRemovalTakesEffectAfterTheTTL(t *testing.T) {
	host := &fakeHost{}
	r, c := newTest(host)
	tok := tagToken(tokenclaims.AbilityTelemetryRead)
	host.coverage[carIn] = &Coverage{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{tokenclaims.AbilityTelemetryRead: sinceJoin}}

	out, err := r.Resolve(context.Background(), tok, carIn)
	require.NoError(t, err)
	require.True(t, out.Covers(carIn))

	// The vehicle leaves the tag with no leave date: the host stops covering it.
	host.set(carIn, nil)
	c.advance(DefaultGrantTTL - time.Second)
	out, err = r.Resolve(context.Background(), tok, carIn)
	require.NoError(t, err)
	assert.True(t, out.Covers(carIn), "within the TTL the earlier answer is served")

	c.advance(time.Second)
	out, err = r.Resolve(context.Background(), tok, carIn)
	require.NoError(t, err)
	assert.Same(t, tok, out, "after the TTL the removal is seen")

	// And a vehicle that joins is seen once the refusal's time has passed.
	host.set(carIn, &Coverage{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{tokenclaims.AbilityTelemetryRead: untilLeft}})
	out, err = r.Resolve(context.Background(), tok, carIn)
	require.NoError(t, err)
	assert.Same(t, tok, out, "within the refusal TTL the refusal is served")
	c.advance(DefaultRefusalTTL)
	out, err = r.Resolve(context.Background(), tok, carIn)
	require.NoError(t, err)
	ws, ok := out.Holds(carIn, tokenclaims.AbilityTelemetryRead)
	require.True(t, ok)
	assert.Equal(t, untilLeft, ws)
}

func TestTTLsAreConfigurable(t *testing.T) {
	host := &fakeHost{coverage: map[string]*Coverage{
		carIn: {Vehicle: carIn, Historical: map[string]tokenclaims.Windows{tokenclaims.AbilityTelemetryRead: sinceJoin}},
	}}
	c := &clock{t: *ts("2026-12-01T00:00:00Z")}
	r := NewResolver(host, Config{GrantTTL: 2 * time.Second, RefusalTTL: time.Minute}, nil)
	r.SetClock(c.now)
	tok := tagToken(tokenclaims.AbilityTelemetryRead)

	for _, subject := range []string{carIn, carOut} {
		_, err := r.Resolve(context.Background(), tok, subject)
		require.NoError(t, err)
	}
	c.advance(2 * time.Second)
	for _, subject := range []string{carIn, carOut} {
		_, err := r.Resolve(context.Background(), tok, subject)
		require.NoError(t, err)
	}
	assert.Equal(t, 3, host.asks(), "the coverage is asked for again, the refusal is not")
}

func TestUnavailableHostFailsClosed(t *testing.T) {
	host := &fakeHost{}
	r, c := newTest(host)
	tok := tagToken(tokenclaims.AbilityTelemetryRead)
	host.coverage[carIn] = &Coverage{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{tokenclaims.AbilityTelemetryRead: sinceJoin}}

	out, err := r.Resolve(context.Background(), tok, carIn)
	require.NoError(t, err)
	require.True(t, out.Covers(carIn))

	host.down = fmt.Errorf("%w: org host: 503 Service Unavailable", ErrUnavailable)
	c.advance(DefaultGrantTTL - time.Second)
	out, err = r.Resolve(context.Background(), tok, carIn)
	require.NoError(t, err, "an answer still in its time needs no host")
	assert.True(t, out.Covers(carIn))

	c.advance(time.Second)
	out, err = r.Resolve(context.Background(), tok, carIn)
	require.ErrorIs(t, err, ErrUnavailable, "an answer past its time is never served")
	assert.Nil(t, out)

	// No answer is not remembered: every check asks again.
	asks := host.asks()
	_, err = r.Resolve(context.Background(), tok, carIn)
	require.ErrorIs(t, err, ErrUnavailable)
	assert.Equal(t, asks+1, host.asks())

	// A vehicle never asked about is unavailable too, not "not covered".
	_, err = r.Resolve(context.Background(), tok, carOut)
	require.ErrorIs(t, err, ErrUnavailable)

	// An Asker error that names nothing is no answer either.
	host.down = errors.New("boom")
	_, err = r.Resolve(context.Background(), tok, carIn)
	require.ErrorIs(t, err, ErrUnavailable)

	host.down = nil
	out, err = r.Resolve(context.Background(), tok, carIn)
	require.NoError(t, err)
	assert.True(t, out.Covers(carIn), "the host is back")
}

// One of two tag grants unanswered leaves what the token reads unknown.
func TestOneUnansweredTagGrantFailsTheRead(t *testing.T) {
	other := "at://did:web:fleet.example/network.dimo.delegation/other"
	host := &unevenHost{down: other}
	r := NewResolver(host, Config{}, nil)
	tok := tagToken(tokenclaims.AbilityTelemetryRead)
	tok.Grants = append(tok.Grants, tokenclaims.Grant{Tag: tagWest, Delegation: other, Abilities: []string{tokenclaims.AbilityLocationPrecise}})
	_, err := r.Resolve(context.Background(), tok, carIn)
	require.ErrorIs(t, err, ErrUnavailable)
}

// unevenHost answers every delegation but one.
type unevenHost struct{ down string }

func (h *unevenHost) Vehicle(_ context.Context, req VehicleRequest) (*Coverage, error) {
	if req.Delegation == h.down {
		return nil, fmt.Errorf("%w: timeout", ErrUnavailable)
	}
	hist := map[string]tokenclaims.Windows{}
	for _, a := range req.Abilities {
		hist[a] = sinceJoin
	}
	return &Coverage{Vehicle: req.Vehicle, Historical: hist}, nil
}

func (h *unevenHost) Tag(context.Context, TagRequest) (*TagPage, error) { return nil, ErrUnavailable }

func TestTwoTagGrantsOverOneVehicle(t *testing.T) {
	other := "at://did:web:fleet.example/network.dimo.delegation/other"
	telemetry, raw := tokenclaims.AbilityTelemetryRead, tokenclaims.AbilityRawRead

	t.Run("their windows are both held", func(t *testing.T) {
		host := &unevenHost{}
		r := NewResolver(host, Config{}, nil)
		tok := tagToken(telemetry)
		tok.Grants = append(tok.Grants, tokenclaims.Grant{Tag: tagWest, Delegation: other, Abilities: []string{tokenclaims.AbilityLocationPrecise}})
		out, err := r.Resolve(context.Background(), tok, carIn)
		require.NoError(t, err)
		_, ok := out.Holds(carIn, telemetry)
		assert.True(t, ok)
		_, ok = out.Holds(carIn, tokenclaims.AbilityLocationPrecise)
		assert.True(t, ok)
	})
	t.Run("one ability under two event scopes: the later answer is ignored", func(t *testing.T) {
		host := &scopedHost{scopes: map[string]*tokenclaims.EventScope{
			delegation: {Types: []string{"dimo.attestation"}},
			other:      {Types: []string{"dimo.status"}},
		}}
		r := NewResolver(host, Config{}, nil)
		tok := tagToken(raw)
		tok.ExpiresAt = tokenExpiry()
		tok.Confirmation = &tokenclaims.Confirmation{JKT: "thumb"}
		tok.Grants = append(tok.Grants, tokenclaims.Grant{Tag: tagWest, Delegation: other, Abilities: []string{raw}})
		out, err := r.Resolve(context.Background(), tok, carIn)
		require.NoError(t, err)
		require.NoError(t, out.Validate())
		_, scope, ok := out.HoldsEvents(carIn, raw)
		require.True(t, ok)
		assert.Equal(t, []string{"dimo.attestation"}, scope.Types)
	})
}

// scopedHost covers every vehicle for raw:read, under a scope per delegation.
type scopedHost struct {
	scopes map[string]*tokenclaims.EventScope
}

func (h *scopedHost) Vehicle(_ context.Context, req VehicleRequest) (*Coverage, error) {
	return &Coverage{Vehicle: req.Vehicle, Events: h.scopes[req.Delegation],
		Historical: map[string]tokenclaims.Windows{tokenclaims.AbilityRawRead: sinceJoin}}, nil
}

func (h *scopedHost) Tag(context.Context, TagRequest) (*TagPage, error) { return nil, ErrUnavailable }

// The fields of one GraphQL query check the same subject at once: one question.
func TestConcurrentChecksAskOnce(t *testing.T) {
	host := &fakeHost{hold: make(chan struct{})}
	r, _ := newTest(host)
	tok := tagToken(tokenclaims.AbilityTelemetryRead)
	host.coverage[carIn] = &Coverage{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{tokenclaims.AbilityTelemetryRead: sinceJoin}}

	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for range n {
		wg.Go(func() {
			out, err := r.Resolve(context.Background(), tok, carIn)
			if err == nil && !out.Covers(carIn) {
				err = errors.New("not covered")
			}
			errs <- err
		})
	}
	// Let them queue on the one question, then answer it.
	require.Eventually(t, func() bool { return host.asks() >= 1 }, time.Second, time.Millisecond)
	time.Sleep(20 * time.Millisecond)
	close(host.hold)
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.Equal(t, 1, host.asks())
}

// A caller that gives up does not wait for the host, and is told to retry.
func TestResolveStopsWithItsContext(t *testing.T) {
	host := &fakeHost{hold: make(chan struct{})}
	defer close(host.hold)
	r, _ := newTest(host)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := r.Resolve(ctx, tagToken(tokenclaims.AbilityTelemetryRead), carIn)
	require.ErrorIs(t, err, ErrUnavailable)
	require.ErrorIs(t, err, context.Canceled)
}

func TestCacheIsSwept(t *testing.T) {
	host := &fakeHost{}
	r, c := newTest(host)
	tok := tagToken(tokenclaims.AbilityTelemetryRead)
	// One short of the size the cache is first swept at.
	for i := range minSweep - 1 {
		_, err := r.Resolve(context.Background(), tok, fmt.Sprintf("did:dimo:car%d", i))
		require.NoError(t, err)
	}
	c.advance(DefaultRefusalTTL)
	_, err := r.Resolve(context.Background(), tok, carIn)
	require.NoError(t, err)
	r.mu.Lock()
	defer r.mu.Unlock()
	assert.Equal(t, 1, len(r.cache), "answers past their time are dropped")
}

func TestVehicles(t *testing.T) {
	telemetry, location := tokenclaims.AbilityTelemetryRead, tokenclaims.AbilityLocationPrecise
	other := "at://did:web:fleet.example/network.dimo.delegation/other"
	page := &TagPage{
		Tag: tagWest, Delegation: delegation, Abilities: []string{telemetry, location}, Next: carLeft, Unread: []string{"did:dimo:carBig"},
		Vehicles: []Coverage{
			{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{telemetry: sinceJoin, location: sinceJoin, tokenclaims.AbilityRawRead: sinceJoin}},
			{Vehicle: carLeft, Live: []string{tokenclaims.AbilityCommandUnlock}, Historical: map[string]tokenclaims.Windows{telemetry: untilLeft}},
			{Vehicle: carOut, Historical: map[string]tokenclaims.Windows{tokenclaims.AbilityRawRead: sinceJoin}},
		},
	}

	t.Run("a page, held to the tag grant's abilities", func(t *testing.T) {
		host := &fakeHost{page: page}
		r, _ := newTest(host)
		got, err := r.Vehicles(context.Background(), tagToken(telemetry, location), tagWest, "", carIn, 50)
		require.NoError(t, err)
		require.Len(t, host.tagAsked, 1)
		assert.Equal(t, TagRequest{
			Delegation: delegation, Caller: caller, Client: app, Tag: tagWest,
			Abilities: []string{telemetry, location}, After: carIn, Limit: 50,
		}, host.tagAsked[0])
		assert.Equal(t, &Page{
			Tag: tagWest, Delegation: delegation, Next: carLeft, Unread: []string{"did:dimo:carBig"},
			Vehicles: []Vehicle{
				{Subject: carIn, Abilities: []AbilityWindows{{Ability: location, Windows: sinceJoin}, {Ability: telemetry, Windows: sinceJoin}}},
				{Subject: carLeft, Abilities: []AbilityWindows{{Ability: telemetry, Windows: untilLeft}}},
			},
		}, got)
	})

	tests := []struct {
		name       string
		tok        *tokenclaims.Token
		tag        string
		delegation string
		pageErr    error
		want       error
		asked      int
	}{
		{name: "no token", want: ErrNoTagGrant, tag: tagWest},
		{name: "a per-vehicle token", tok: &tokenclaims.Token{Grants: []tokenclaims.Grant{{Subject: carIn, Abilities: []string{telemetry}}}}, tag: tagWest, want: ErrNoTagGrant},
		{name: "a tag grant for another tag", tok: tagToken(telemetry), tag: tagWest + "2", want: ErrNoTagGrant},
		{name: "a delegation the token does not hold the tag under", tok: tagToken(telemetry), tag: tagWest, delegation: other, want: ErrNoTagGrant},
		{name: "the host gives no answer", tok: tagToken(telemetry), tag: tagWest, pageErr: fmt.Errorf("%w: down", ErrUnavailable), want: ErrUnavailable, asked: 1},
		{name: "an error that names nothing is no answer", tok: tagToken(telemetry), tag: tagWest, pageErr: errors.New("boom"), want: ErrUnavailable, asked: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host := &fakeHost{page: page, pageErr: tt.pageErr}
			r, _ := newTest(host)
			_, err := r.Vehicles(context.Background(), tt.tok, tt.tag, tt.delegation, "", 10)
			require.ErrorIs(t, err, tt.want)
			assert.Len(t, host.tagAsked, tt.asked)
		})
	}

	t.Run("the host refuses", func(t *testing.T) {
		host := &fakeHost{pageErr: &Refusal{Status: 403, Code: "revoked", Message: "revoked"}}
		r, _ := newTest(host)
		_, err := r.Vehicles(context.Background(), tagToken(telemetry), tagWest, "", "", 10)
		refusal, ok := errors.AsType[*Refusal](err)
		require.True(t, ok)
		assert.Equal(t, "revoked", refusal.Code)
		assert.NotErrorIs(t, err, ErrUnavailable)
	})

	t.Run("one tag under two delegations", func(t *testing.T) {
		host := &fakeHost{page: page}
		r, _ := newTest(host)
		tok := tagToken(telemetry)
		tok.Grants = append(tok.Grants, tokenclaims.Grant{Tag: tagWest, Delegation: other, Abilities: []string{location}})
		_, err := r.Vehicles(context.Background(), tok, tagWest, "", "", 10)
		require.ErrorIs(t, err, ErrAmbiguous)
		assert.ErrorContains(t, err, other)
		assert.Empty(t, host.tagAsked)

		_, err = r.Vehicles(context.Background(), tok, tagWest, other, "", 10)
		require.NoError(t, err)
		require.Len(t, host.tagAsked, 1)
		assert.Equal(t, other, host.tagAsked[0].Delegation)
		assert.Equal(t, []string{location}, host.tagAsked[0].Abilities)
	})
}

func TestForAndWith(t *testing.T) {
	telemetry := tokenclaims.AbilityTelemetryRead
	cov := &Coverage{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{telemetry: sinceJoin}}

	t.Run("no resolver: a tag grant grants nothing", func(t *testing.T) {
		tok := tagToken(telemetry)
		for _, ctx := range []context.Context{context.Background(), With(context.Background(), nil)} {
			out, err := For(ctx, tok, carIn)
			require.NoError(t, err)
			assert.Same(t, tok, out)
			_, err = Vehicles(ctx, tok, tagWest, "", "", 10)
			require.ErrorIs(t, err, ErrDisabled)
		}
	})
	t.Run("one request keeps the answer it started with", func(t *testing.T) {
		host := &fakeHost{}
		r, c := newTest(host)
		host.coverage[carIn] = cov
		tok := tagToken(telemetry)
		ctx := With(context.Background(), r)

		first, err := For(ctx, tok, carIn)
		require.NoError(t, err)
		require.True(t, first.Covers(carIn))

		host.set(carIn, nil)
		c.advance(time.Hour)
		again, err := For(ctx, tok, carIn)
		require.NoError(t, err)
		assert.Same(t, first, again)
		assert.Equal(t, 1, host.asks())

		// The next request asks.
		next, err := For(With(context.Background(), r), tok, carIn)
		require.NoError(t, err)
		assert.Same(t, tok, next)
	})
	t.Run("no answer is not kept for the request", func(t *testing.T) {
		host := &fakeHost{down: ErrUnavailable}
		r, _ := newTest(host)
		host.coverage[carIn] = cov
		tok := tagToken(telemetry)
		ctx := With(context.Background(), r)
		_, err := For(ctx, tok, carIn)
		require.ErrorIs(t, err, ErrUnavailable)
		host.down = nil
		out, err := For(ctx, tok, carIn)
		require.NoError(t, err)
		assert.True(t, out.Covers(carIn))
	})
}

func tokenExpiry() *jwt.NumericDate { return jwt.NewNumericDate(time.Now().Add(time.Hour)) }

// What a tag grant gives over a vehicle passes the verifier before it counts:
// stale gives nothing, no verdict is no answer, and a clipped copy is used.
func TestResolveVerifiesWhatItBuilds(t *testing.T) {
	const car = "did:dimo:car1"
	tok := &tokenclaims.Token{Subject: "did:dimo:agent", Grants: []tokenclaims.Grant{{
		Tag: "at://did:dimo:org/network.dimo.org.tag/vans", Delegation: "at://did:dimo:org/network.dimo.delegation/g",
		Abilities: []string{tokenclaims.AbilityTelemetryRead},
	}}}
	for name, tc := range map[string]struct {
		verify  Verifier
		covers  bool
		wantErr error
	}{
		"current": {verify: func(_ context.Context, tok *tokenclaims.Token) (*tokenclaims.Token, error) { return tok, nil }, covers: true},
		"stale": {verify: func(context.Context, *tokenclaims.Token) (*tokenclaims.Token, error) {
			return nil, fmt.Errorf("%w: era moved", ErrStale)
		}},
		"unreadable": {verify: func(context.Context, *tokenclaims.Token) (*tokenclaims.Token, error) {
			return nil, errors.New("directory down")
		}, wantErr: ErrUnavailable},
		"clipped to nothing": {verify: func(_ context.Context, tok *tokenclaims.Token) (*tokenclaims.Token, error) {
			out := *tok
			out.Grants = nil
			return &out, nil
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r := NewResolver(verifyAsker{car}, Config{}, nil)
			r.SetVerifier(tc.verify)
			out, err := r.Resolve(t.Context(), tok, car)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.covers, out.Covers(car))
		})
	}
}

type verifyAsker struct{ car string }

func (a verifyAsker) Vehicle(context.Context, VehicleRequest) (*Coverage, error) {
	era := uint64(1)
	return &Coverage{Vehicle: a.car, Historical: map[string]tokenclaims.Windows{tokenclaims.AbilityTelemetryRead: {{}}}, Era: &era}, nil
}

func (a verifyAsker) Tag(context.Context, TagRequest) (*TagPage, error) {
	return nil, errors.New("unused")
}
