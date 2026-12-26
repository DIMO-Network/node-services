package access

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	tagGrant   = "at://did:web:org.example/network.dimo.delegation/3mb2tag"
	otherGrant = "at://did:web:org.example/network.dimo.delegation/3mb2other"
	fleetTag   = "at://did:web:org.example/network.dimo.org.tag/night-shift"
)

// underAuthorizer answers for each delegation by its own coverage or error,
// and counts the asks. Its any-grant answer always covers.
type underAuthorizer struct {
	mu    sync.Mutex
	cov   map[string]*delegation.Coverage
	err   map[string]error
	calls map[string]int
	any   int
}

func (f *underAuthorizer) Authorize(context.Context, string, string, []string) (*delegation.Coverage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.any++
	return &delegation.Coverage{Historical: map[string]delegation.Set{"telemetry:read": delegation.All()}}, nil
}

func (f *underAuthorizer) AuthorizeUnder(_ context.Context, uri, _, _ string, _ []string) (*delegation.Coverage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[uri]++
	return f.cov[uri], f.err[uri]
}

// A vehicle that left the tag has a window that ends when it left: its
// readings from before are the owner's, and those from after are not.
func TestCheckUnderReadsTheWindowOfTheVehiclesTimeInTheTag(t *testing.T) {
	t.Parallel()
	auth := &underAuthorizer{cov: map[string]*delegation.Coverage{tagGrant: {
		Vehicle:    vehicle,
		Historical: map[string]delegation.Set{"telemetry:read": span("2026-06-01T00:00:00Z", "2026-07-01T00:00:00Z")},
	}}}
	c := NewChecker(auth, Config{})

	got, err := c.CheckUnder(context.Background(), tagGrant, owner, vehicle, []string{"telemetry:read"}, at("2026-06-30T23:59:59Z"))
	require.NoError(t, err)
	assert.Equal(t, Allowed, got, "stamped while the vehicle was in the tag")

	got, err = c.CheckUnder(context.Background(), tagGrant, owner, vehicle, []string{"telemetry:read"}, at("2026-07-01T00:00:01Z"))
	require.NoError(t, err)
	assert.Equal(t, Outside, got, "stamped after it left")
	assert.Equal(t, 1, auth.calls[tagGrant], "both readings share the one answer")
	assert.Zero(t, auth.any, "another grant of the owner's must not be asked about")
}

// An answer under one delegation says nothing under another, nor for the
// question that lets any grant count.
func TestCheckUnderRemembersEachDelegationApart(t *testing.T) {
	t.Parallel()
	auth := &underAuthorizer{
		cov: map[string]*delegation.Coverage{tagGrant: {Historical: map[string]delegation.Set{"telemetry:read": delegation.All()}}},
		err: map[string]error{otherGrant: &Refusal{Code: "not_covered", Message: "the vehicle is not in the tag"}},
	}
	c := NewChecker(auth, Config{})
	ctx, abilities, now := context.Background(), []string{"telemetry:read"}, time.Now()

	for range 2 {
		got, err := c.CheckUnder(ctx, tagGrant, owner, vehicle, abilities, now)
		require.NoError(t, err)
		assert.Equal(t, Allowed, got)
		got, err = c.CheckUnder(ctx, otherGrant, owner, vehicle, abilities, now)
		require.NoError(t, err)
		assert.Equal(t, Denied, got)
		got, err = c.Check(ctx, owner, vehicle, abilities, now)
		require.NoError(t, err)
		assert.Equal(t, Allowed, got)
	}
	assert.Equal(t, map[string]int{tagGrant: 1, otherGrant: 1}, auth.calls)
	assert.Equal(t, 1, auth.any)
}

// A Checker over something that can only let any grant count gives no answer
// under one delegation: the any-grant answer would be for more.
func TestCheckUnderNeedsAnAuthorizerThatAsksUnderOne(t *testing.T) {
	t.Parallel()
	auth := &fakeAuthorizer{cov: &delegation.Coverage{Historical: map[string]delegation.Set{"telemetry:read": delegation.All()}}}
	got, err := NewChecker(auth, Config{}).CheckUnder(context.Background(), tagGrant, owner, vehicle, []string{"telemetry:read"}, time.Now())
	require.ErrorIs(t, err, ErrUnavailable)
	assert.Equal(t, Denied, got)
	assert.Zero(t, auth.calls)
}

func TestOrgHostAuthorizeUnderNamesTheDelegation(t *testing.T) {
	t.Parallel()
	var got map[string]any
	h := newOrgHost(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/authorize", r.URL.Path)
		assert.Equal(t, "DPoP identity-token", r.Header.Get("Authorization"))
		assert.NotEmpty(t, r.Header.Get("DPoP"))
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		_, _ = w.Write([]byte(`{"vehicle":"did:dimo:vehicle","historical":{"telemetry:read":[["2026-06-01T00:00:00Z","2026-07-01T00:00:00Z"]]},"chain":["` + tagGrant + `"],"at":"2026-12-26T00:00:00Z","era":2}`))
	}).ForReadings()

	cov, err := h.AuthorizeUnder(context.Background(), tagGrant, owner, vehicle, []string{"telemetry:read"})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{
		"uri": tagGrant, "caller": owner, "vehicle": vehicle, "abilities": []any{"telemetry:read"}, "background": true,
	}, got, "the delegation is named, and anyGrant is not sent")
	assert.True(t, cov.Historical["telemetry:read"].Contains(at("2026-06-15T00:00:00Z")))
	assert.False(t, cov.Historical["telemetry:read"].Contains(at("2026-07-02T00:00:00Z")))
}

// What the host answers a question under one delegation, and what a Checker
// makes of it.
func TestCheckUnderAgainstTheOrgHost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		refused bool
	}{
		{"the vehicle is not in the tag", http.StatusForbidden, `{"error":"no","code":"not_covered"}`, true},
		{"revoked", http.StatusForbidden, `{"error":"no","code":"revoked"}`, true},
		{"not valid yet or any more", http.StatusForbidden, `{"error":"no","code":"not_valid"}`, true},
		{"the owner is not the recipient", http.StatusForbidden, `{"error":"no","code":"unauthorized"}`, true},
		{"the delegation is gone", http.StatusNotFound, `{"error":"no such record","code":"not_found"}`, true},
		{"a 404 of something else", http.StatusNotFound, `<p>not found</p>`, false},
		{"busy", http.StatusServiceUnavailable, `{"error":"busy","code":"busy"}`, false},
		{"limited", http.StatusTooManyRequests, `{"error":"too many requests","code":"too_many_requests"}`, false},
		{"server error", http.StatusInternalServerError, ``, false},
		{"unauthenticated", http.StatusUnauthorized, ``, false},
		{"vt's token refused", http.StatusForbidden, `{"error":"scope","code":"insufficient_scope"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newOrgHost(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			got, err := NewChecker(h, Config{}).CheckUnder(context.Background(), tagGrant, owner, vehicle, []string{"telemetry:read"}, time.Now())
			assert.Equal(t, Denied, got)
			if tc.refused {
				require.NoError(t, err, "a refusal is an answer")
				return
			}
			require.ErrorIs(t, err, ErrUnavailable, "no answer is never a denial")
		})
	}
}

// The any-grant question keeps its reading of a 404: the host does not know
// what was asked about, which says nothing about the owner.
func TestOrgHostAuthorizeStillTakesNotFoundForNoAnswer(t *testing.T) {
	t.Parallel()
	h := newOrgHost(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"no such record","code":"not_found"}`))
	})
	_, err := h.Authorize(context.Background(), owner, vehicle, []string{"telemetry:read"})
	require.ErrorIs(t, err, ErrUnavailable)
	assert.NotErrorIs(t, err, vtnats.ErrUpstream, "and asking again would get the same")
	var refusal *Refusal
	assert.NotErrorAs(t, err, &refusal)
}

func TestOrgHostAuthorizeTagPagesThroughNext(t *testing.T) {
	t.Parallel()
	var asked []map[string]any
	h := newOrgHost(t, func(w http.ResponseWriter, r *http.Request) {
		var q map[string]any
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&q))
		asked = append(asked, q)
		vehicleOf := func(n int, window string) string {
			return fmt.Sprintf(`{"vehicle":"did:dimo:v%d","historical":{"telemetry:read":[%s]},"chain":["%s"],"era":0}`, n, window, tagGrant)
		}
		head := `{"tag":"` + fleetTag + `","delegation":"` + tagGrant + `","abilities":["telemetry:read"],"chain":["` + tagGrant + `"],"at":"2026-12-26T00:00:00Z",`
		switch q["after"] {
		case nil:
			_, _ = w.Write([]byte(head + `"vehicles":[` + vehicleOf(1, `["2026-01-02T00:00:00Z",null]`) + `,` + vehicleOf(2, `["2026-01-02T00:00:00Z","2026-03-01T00:00:00Z"]`) + `],"next":"did:dimo:v2"}`))
		case "did:dimo:v2":
			_, _ = w.Write([]byte(head + `"vehicles":[` + vehicleOf(3, `["2026-05-01T00:00:00Z",null]`) + `],"unread":["did:dimo:v4"]}`))
		default:
			t.Errorf("unexpected cursor %v", q["after"])
		}
	})

	var vehicles []string
	after := ""
	for {
		page, err := h.AuthorizeTag(context.Background(), tagGrant, owner, fleetTag, []string{"telemetry:read", "command:lock"}, after, 2)
		require.NoError(t, err)
		assert.Equal(t, fleetTag, page.Tag)
		assert.Equal(t, tagGrant, page.Delegation)
		assert.Equal(t, []string{"telemetry:read"}, page.Abilities, "the host leaves out what the delegation does not give, or that reads no data")
		assert.Equal(t, at("2026-12-26T00:00:00Z"), page.At)
		for _, v := range page.Vehicles {
			vehicles = append(vehicles, v.Vehicle)
		}
		if page.Next == "" {
			assert.Equal(t, []string{"did:dimo:v4"}, page.Unread)
			break
		}
		after = page.Next
	}
	assert.Equal(t, []string{"did:dimo:v1", "did:dimo:v2", "did:dimo:v3"}, vehicles)
	require.Len(t, asked, 2)
	assert.Equal(t, map[string]any{
		"uri": tagGrant, "caller": owner, "tag": fleetTag, "abilities": []any{"telemetry:read", "command:lock"}, "limit": float64(2),
	}, asked[0], "no vehicle, no anyGrant, and no cursor on the first page")
	assert.Equal(t, "did:dimo:v2", asked[1]["after"])
}

// With no page asked for, only the delegation's standing over the tag comes
// back, and the request carries no limit.
func TestOrgHostAuthorizeTagStandingAlone(t *testing.T) {
	t.Parallel()
	var q map[string]any
	h := newOrgHost(t, func(w http.ResponseWriter, r *http.Request) {
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&q))
		_, _ = w.Write([]byte(`{"tag":"` + fleetTag + `","delegation":"` + tagGrant + `","abilities":["telemetry:read"],"chain":[],"at":"2026-12-26T00:00:00Z","vehicles":[]}`))
	})
	standing, err := h.AuthorizeTag(context.Background(), tagGrant, owner, fleetTag, []string{"telemetry:read"}, "", 0)
	require.NoError(t, err)
	assert.Equal(t, []string{"telemetry:read"}, standing.Abilities)
	assert.Empty(t, standing.Vehicles)
	assert.NotContains(t, q, "limit")
	assert.NotContains(t, q, "after")
}

func TestOrgHostAuthorizeTagRefusalsAndNoAnswer(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name   string
		status int
		body   string
		code   string // of the refusal; empty for no answer
	}{
		{"revoked", http.StatusForbidden, `{"error":"no","code":"revoked"}`, "revoked"},
		{"another tag, or abilities it does not give", http.StatusForbidden, `{"error":"no","code":"not_covered"}`, "not_covered"},
		{"the caller is not the recipient", http.StatusForbidden, `{"error":"no","code":"unauthorized"}`, "unauthorized"},
		{"the delegation is gone", http.StatusNotFound, `{"error":"no such record","code":"not_found"}`, "not_found"},
		{"busy", http.StatusServiceUnavailable, `{"error":"busy","code":"busy"}`, ""},
		{"server error", http.StatusBadGateway, `<p>bad gateway</p>`, ""},
		{"unauthenticated", http.StatusUnauthorized, ``, ""},
		{"not an answer", http.StatusOK, `not json`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newOrgHost(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			})
			_, err := h.AuthorizeTag(context.Background(), tagGrant, owner, fleetTag, []string{"telemetry:read"}, "", 100)
			var refusal *Refusal
			if tc.code != "" {
				require.ErrorAs(t, err, &refusal)
				assert.Equal(t, tc.code, refusal.Code)
				assert.NotErrorIs(t, err, ErrUnavailable)
				return
			}
			require.ErrorIs(t, err, ErrUnavailable)
			assert.NotErrorAs(t, err, &refusal)
		})
	}
}
