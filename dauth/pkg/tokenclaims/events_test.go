package tokenclaims

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const car = "did:dimo:car"

var attestations = &EventScope{Types: []string{"dimo.attestation"}, Sources: []string{"did:web:relay.example"}}

// scopedToken is a token that is valid apart from whatever its grants say.
func scopedToken(grants ...Grant) *Token {
	tok := &Token{Grants: grants, Confirmation: &Confirmation{JKT: "thumbprint"}}
	tok.Subject = "did:dimo:me"
	tok.ExpiresAt = jwt.NewNumericDate(time.Now().Add(time.Hour))
	return tok
}

func TestEventScopeJSON(t *testing.T) {
	g := Grant{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{}}, Events: attestations}
	b, err := json.Marshal(g)
	require.NoError(t, err)
	assert.JSONEq(t, `{"subject":"did:dimo:car","abilities":["raw:read"],"windows":[[null,null]],
		"events":{"types":["dimo.attestation"],"sources":["did:web:relay.example"]}}`, string(b))

	var back Grant
	require.NoError(t, json.Unmarshal(b, &back))
	assert.Equal(t, g, back)

	// A grant without a scope says nothing about events, as before.
	b, err = json.Marshal(Grant{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{}}})
	require.NoError(t, err)
	assert.NotContains(t, string(b), "events")
}

func TestValidateEventScope(t *testing.T) {
	windows := Windows{{}}
	ok := scopedToken(Grant{Subject: car, Abilities: []string{AbilityRawRead, AbilityDocumentsRead}, Windows: windows, Events: attestations})
	require.NoError(t, ok.Validate())

	cases := map[string][]Grant{
		"restricts nothing": {{Subject: car, Abilities: []string{AbilityRawRead}, Windows: windows, Events: &EventScope{}}},
		"empty value":       {{Subject: car, Abilities: []string{AbilityRawRead}, Windows: windows, Events: &EventScope{Types: []string{""}}}},
		"repeated value":    {{Subject: car, Abilities: []string{AbilityRawRead}, Windows: windows, Events: &EventScope{IDs: []string{"a", "a"}}}},
		"beside an ability it cannot narrow": {
			{Subject: car, Abilities: []string{AbilityRawRead, AbilityTelemetryRead}, Windows: windows, Events: attestations}},
		"one ability under two scopes": {
			{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{End: ts("2026-01-01T00:00:00Z")}}, Events: attestations},
			{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{Start: ts("2026-01-01T00:00:00Z")}}, Events: &EventScope{Types: []string{"dimo.status"}}}},
		"one ability scoped and in full": {
			{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{End: ts("2026-01-01T00:00:00Z")}}, Events: attestations},
			{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{Start: ts("2026-01-01T00:00:00Z")}}}},
	}
	for name, grants := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, scopedToken(grants...).Validate())
		})
	}

	// Two grants of one ability may share a scope: the issuer splits a
	// coverage by window, and puts the scope on each piece.
	split := scopedToken(
		Grant{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{End: ts("2026-01-01T00:00:00Z")}}, Events: attestations},
		Grant{Subject: car, Abilities: []string{AbilityDocumentsRead}, Windows: Windows{{Start: ts("2026-02-01T00:00:00Z")}},
			Events: &EventScope{Sources: []string{"did:web:relay.example"}, Types: []string{"dimo.attestation"}}},
	)
	assert.NoError(t, split.Validate())
}

// A scoped grant is not the ability in full. Holds, which every check that
// knows nothing of scopes asks, must not see it.
func TestHoldsIgnoresScopedGrants(t *testing.T) {
	tok := scopedToken(Grant{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{}}, Events: attestations})

	_, ok := tok.Holds(car, AbilityRawRead)
	assert.False(t, ok)
	assert.True(t, tok.Covers(car), "the token still names the subject")

	ws, scope, ok := tok.HoldsEvents(car, AbilityRawRead)
	require.True(t, ok)
	assert.Equal(t, attestations, scope)
	assert.Equal(t, Windows{{}}, ws)

	_, _, ok = tok.HoldsEvents(car, AbilityDocumentsRead)
	assert.False(t, ok)
}

func TestHoldsEvents(t *testing.T) {
	plain := scopedToken(
		Grant{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{End: ts("2026-01-01T00:00:00Z")}}},
		Grant{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{Start: ts("2026-02-01T00:00:00Z")}}},
	)
	ws, scope, ok := plain.HoldsEvents(car, AbilityRawRead)
	require.True(t, ok)
	assert.Nil(t, scope)
	assert.Len(t, ws, 2)
	held, ok := plain.Holds(car, AbilityRawRead)
	require.True(t, ok)
	assert.Equal(t, ws, held, "without a scope the two agree")

	// Windows of grants sharing a scope are unioned, as without one.
	same := scopedToken(
		Grant{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{End: ts("2026-01-01T00:00:00Z")}}, Events: attestations},
		Grant{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{Start: ts("2026-02-01T00:00:00Z")}}, Events: attestations},
	)
	ws, scope, ok = same.HoldsEvents(car, AbilityRawRead)
	require.True(t, ok)
	assert.Equal(t, attestations, scope)
	assert.Len(t, ws, 2)

	// Validate refuses a token like this; given one anyway, nothing is held.
	mixed := scopedToken(
		Grant{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{End: ts("2026-01-01T00:00:00Z")}}, Events: attestations},
		Grant{Subject: car, Abilities: []string{AbilityRawRead}, Windows: Windows{{Start: ts("2026-02-01T00:00:00Z")}}},
	)
	_, _, ok = mixed.HoldsEvents(car, AbilityRawRead)
	assert.False(t, ok)
	_, ok = mixed.Holds(car, AbilityRawRead)
	assert.False(t, ok)
}

func TestEventScopeAdmits(t *testing.T) {
	var none *EventScope
	assert.True(t, none.Admits("anything", "anyone", "any"))

	assert.True(t, attestations.Admits("dimo.attestation", "did:web:relay.example", "any-id"))
	assert.False(t, attestations.Admits("dimo.status", "did:web:relay.example", "any-id"))
	assert.False(t, attestations.Admits("dimo.attestation", "did:web:other.example", "any-id"))

	pinned := &EventScope{IDs: []string{"a"}}
	assert.True(t, pinned.Admits("dimo.status", "did:web:other.example", "a"))
	assert.False(t, pinned.Admits("dimo.status", "did:web:other.example", "b"))
}

func TestNarrowTo(t *testing.T) {
	allowed := []string{"a", "b"}

	out, _, ok := NarrowTo([]string{"x"}, nil)
	assert.True(t, ok)
	assert.Equal(t, []string{"x"}, out, "an unrestricted dimension leaves the request alone")

	out, _, ok = NarrowTo(nil, allowed)
	assert.True(t, ok)
	assert.Equal(t, allowed, out, "an open request is pinned to what is allowed")

	out, _, ok = NarrowTo([]string{"b"}, allowed)
	assert.True(t, ok)
	assert.Equal(t, []string{"b"}, out)

	_, outside, ok := NarrowTo([]string{"a", "c"}, allowed)
	assert.False(t, ok, "one value outside refuses the request; it is not served in part")
	assert.Equal(t, "c", outside)
}

func TestEventScopeEqual(t *testing.T) {
	var none *EventScope
	assert.True(t, none.Equal(nil))
	assert.False(t, none.Equal(attestations))
	assert.False(t, attestations.Equal(nil))
	assert.True(t, (&EventScope{Types: []string{"a", "b"}}).Equal(&EventScope{Types: []string{"b", "a"}}), "order is not meaning")
	assert.False(t, (&EventScope{Types: []string{"a"}}).Equal(&EventScope{Types: []string{"a", "b"}}))
	assert.False(t, (&EventScope{Types: []string{"a"}}).Equal(&EventScope{Sources: []string{"a"}}))
}
