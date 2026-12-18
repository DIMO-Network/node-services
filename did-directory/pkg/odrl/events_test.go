package odrl

import (
	"encoding/json"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// eventGrant gives the renter raw:read over the car, limited to scope.
func eventGrant(scope *delegation.EventScope) delegation.Record {
	return delegation.Record{
		Type:      delegation.TypeDelegation,
		From:      avis,
		To:        renter,
		Covers:    delegation.Covers{Vehicle: car},
		Abilities: []string{"raw:read"},
		Events:    scope,
	}
}

// constraints returns the permission's constraints as the policy spells them.
func constraints(t *testing.T, data []byte) []map[string]any {
	t.Helper()
	var p struct {
		Permission []struct {
			Constraint []map[string]any `json:"constraint"`
		} `json:"permission"`
	}
	require.NoError(t, json.Unmarshal(data, &p))
	require.Len(t, p.Permission, 1)
	return p.Permission[0].Constraint
}

// editConstraints marshals rec and lets edit rewrite its constraints.
func editConstraints(t *testing.T, rec delegation.Record, edit func(cs []any) []any) []byte {
	t.Helper()
	data, err := Marshal(&rec, grantURI)
	require.NoError(t, err)
	var raw map[string]any
	require.NoError(t, json.Unmarshal(data, &raw))
	perm := raw["permission"].([]any)[0].(map[string]any)
	cs, _ := perm["constraint"].([]any)
	perm["constraint"] = edit(cs)
	out, err := json.Marshal(raw)
	require.NoError(t, err)
	return out
}

func TestEventScope_IsOneConstraintPerDimension(t *testing.T) {
	rec := eventGrant(&delegation.EventScope{
		Types:   []string{"dimo.attestation", "dimo.status"},
		Sources: []string{"did:web:relay.example"},
	})
	data, err := Marshal(&rec, grantURI)
	require.NoError(t, err)

	assert.Equal(t, []map[string]any{
		{"leftOperand": "dimo:eventType", "operator": "isAnyOf", "rightOperand": []any{"dimo.attestation", "dimo.status"}},
		{"leftOperand": "dimo:eventSource", "operator": "isAnyOf", "rightOperand": []any{"did:web:relay.example"}},
	}, constraints(t, data), "a dimension the scope leaves open has no constraint")

	assert.Equal(t, rec, roundTrip(t, rec))
}

func TestEventScope_IDsRoundTrip(t *testing.T) {
	rec := eventGrant(&delegation.EventScope{IDs: []string{"evt-1", "evt-2"}})
	assert.Equal(t, rec, roundTrip(t, rec))
}

func TestEventScope_AbsentMeansEveryEvent(t *testing.T) {
	rec := eventGrant(nil)
	data, err := Marshal(&rec, grantURI)
	require.NoError(t, err)
	assert.Empty(t, constraints(t, data))
	assert.Nil(t, roundTrip(t, rec).Events)
}

// Each of these would read a policy as wider than it is written.
func TestEventScope_Refused(t *testing.T) {
	scoped := eventGrant(&delegation.EventScope{Types: []string{"dimo.attestation"}})
	typeConstraint := func(op string, right any) map[string]any {
		return map[string]any{"leftOperand": LeftEventType, "operator": op, "rightOperand": right}
	}

	cases := map[string]struct {
		rec  delegation.Record
		edit func(cs []any) []any
		want error
	}{
		// "none of these" over the same list is every other type.
		"isNoneOf": {scoped, func([]any) []any { return []any{typeConstraint("isNoneOf", []any{"dimo.attestation"})} }, ErrUnsupported},
		"eq":       {scoped, func([]any) []any { return []any{typeConstraint(OpEQ, "dimo.attestation")} }, ErrUnsupported},
		// Two lists mean their intersection; keeping the last could keep the wider.
		"the same operand twice": {scoped, func(cs []any) []any {
			return append(cs, typeConstraint(OpIsAnyOf, []any{"dimo.attestation", "dimo.status"}))
		}, ErrUnsupported},
		// An empty list would be dropped on the way out, leaving every type.
		"an empty list": {scoped, func([]any) []any { return []any{typeConstraint(OpIsAnyOf, []any{})} }, ErrNotODRL},
		"not a list":    {scoped, func([]any) []any { return []any{typeConstraint(OpIsAnyOf, "dimo.attestation")} }, ErrNotODRL},
		"not strings":   {scoped, func([]any) []any { return []any{typeConstraint(OpIsAnyOf, []any{1})} }, ErrNotODRL},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, _, err := Unmarshal(editConstraints(t, c.rec, c.edit))
			assert.ErrorIs(t, err, c.want)
		})
	}

	// A scope beside an ability it cannot narrow is the record's to refuse, on
	// the way in as on the way out.
	t.Run("beside telemetry:read", func(t *testing.T) {
		plain := eventGrant(nil)
		plain.Abilities = []string{"raw:read", "telemetry:read"}
		_, _, _, err := Unmarshal(editConstraints(t, plain, func(cs []any) []any {
			return append(cs, typeConstraint(OpIsAnyOf, []any{"dimo.attestation"}))
		}))
		assert.ErrorContains(t, err, "event scope")

		bad := eventGrant(&delegation.EventScope{Types: []string{"dimo.attestation"}})
		bad.Abilities = []string{"raw:read", "telemetry:read"}
		_, err = Marshal(&bad, grantURI)
		assert.ErrorContains(t, err, "event scope")
	})
}

// Normalize is what the org host stores. A scoped policy comes out with its
// scope, spelled the one way this codec spells it.
func TestEventScope_Normalize(t *testing.T) {
	rec := eventGrant(&delegation.EventScope{Types: []string{"dimo.attestation"}, IDs: []string{"evt-1"}})
	data, err := Marshal(&rec, grantURI)
	require.NoError(t, err)
	out, back, err := Normalize(data, grantURI)
	require.NoError(t, err)
	assert.Equal(t, rec.Events, back.Events)
	assert.Equal(t, []map[string]any{
		{"leftOperand": "dimo:eventType", "operator": "isAnyOf", "rightOperand": []any{"dimo.attestation"}},
		{"leftOperand": "dimo:eventId", "operator": "isAnyOf", "rightOperand": []any{"evt-1"}},
	}, constraints(t, out))
}
