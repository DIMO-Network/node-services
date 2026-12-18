package delegation

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// scopedGrant is the owner giving the insurer raw:read over car, limited to
// the scope.
func scopedGrant(scope *EventScope) Record {
	rec := delegation(owner, insurer, Covers{Vehicle: car}, AbilityRawRead)
	rec.Events = scope
	return rec
}

func TestValidate_EventScope(t *testing.T) {
	ok := scopedGrant(&EventScope{Types: []string{"dimo.attestation"}, Sources: []string{"did:web:relay.example"}, IDs: []string{"a", "b"}})
	require.NoError(t, ok.Validate())

	both := scopedGrant(&EventScope{Types: []string{"dimo.document.vehicle.registration"}})
	both.Abilities = []string{AbilityRawRead, AbilityDocumentsRead}
	require.NoError(t, both.Validate(), "both abilities that read cloud events may sit under one scope")

	cases := map[string]func(r *Record){
		"restricts nothing": func(r *Record) { r.Events = &EventScope{} },
		"empty value":       func(r *Record) { r.Events = &EventScope{Types: []string{"dimo.attestation", ""}} },
		"repeated value":    func(r *Record) { r.Events = &EventScope{IDs: []string{"a", "a"}} },
		"too many values": func(r *Record) {
			ids := make([]string, MaxEventScopeValues+1)
			for i := range ids {
				ids[i] = fmt.Sprintf("evt-%d", i)
			}
			r.Events = &EventScope{IDs: ids}
		},
		"too many bytes": func(r *Record) { r.Events = &EventScope{IDs: []string{strings.Repeat("x", MaxEventScopeBytes+1)}} },
		"beside a decoded ability": func(r *Record) {
			r.Abilities = []string{AbilityRawRead, "telemetry:read"}
		},
		"beside a live ability": func(r *Record) {
			r.Abilities = []string{AbilityRawRead, "command:unlock"}
		},
		"on a role": func(r *Record) {
			r.Type = TypeRole
			r.From, r.To = avis, alice
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := scopedGrant(&EventScope{Types: []string{"dimo.attestation"}})
			mutate(&r)
			assert.Error(t, r.Validate())
		})
	}
}

func TestEventScope_Within(t *testing.T) {
	attest := &EventScope{Types: []string{"dimo.attestation"}}
	attestFromRelay := &EventScope{Types: []string{"dimo.attestation"}, Sources: []string{"did:web:relay.example"}}
	twoTypes := &EventScope{Types: []string{"dimo.attestation", "dimo.status"}}
	fromRelay := &EventScope{Sources: []string{"did:web:relay.example"}}

	cases := []struct {
		name         string
		inner, outer *EventScope
		want         bool
	}{
		{"anything is within no scope", attest, nil, true},
		{"no scope is within no scope", nil, nil, true},
		{"no scope is not within a scope", nil, attest, false},
		{"equal", attest, attest, true},
		{"fewer types", attest, twoTypes, true},
		{"more types", twoTypes, attest, false},
		{"adds a dimension", attestFromRelay, attest, true},
		{"drops a dimension", attest, attestFromRelay, false},
		{"restricts another dimension only", fromRelay, attest, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, c.inner.within(c.outer))
		})
	}
}

// The coverage of a scoped grant carries its scope, on the filtered answer
// Authorize gives the issuer as well as on the unfiltered one.
func TestEventScope_InCoverage(t *testing.T) {
	r := newResolver()
	r.control(t, car, owner)
	scope := &EventScope{Types: []string{"dimo.attestation"}, Sources: []string{"did:web:relay.example"}}
	u := uri(owner, "insurer")
	r.put(u, scopedGrant(scope), day(1))
	e := &Evaluator{Resolver: r}

	cov, err := e.Coverage(ctx, u, car, day(2))
	require.NoError(t, err)
	assert.Equal(t, scope, cov.Events)

	cov, err = e.Authorize(ctx, u, insurer, "", car, []string{AbilityRawRead}, day(2))
	require.NoError(t, err)
	assert.Equal(t, scope, cov.Events)
	assert.Equal(t, All(), cov.Historical[AbilityRawRead])

	// An unscoped grant says nothing about events.
	plain := uri(owner, "plain")
	r.put(plain, delegation(owner, insurer, Covers{Vehicle: car}, AbilityRawRead), day(1))
	cov, err = e.Authorize(ctx, plain, insurer, "", car, []string{AbilityRawRead}, day(2))
	require.NoError(t, err)
	assert.Nil(t, cov.Events)

	// The controller's own access is never scoped.
	cov, err = e.AuthorizeController(ctx, owner, nil, car, []string{AbilityRawRead}, day(2))
	require.NoError(t, err)
	assert.Nil(t, cov.Events)
}

// A redelegation keeps or shrinks its basis's event scope. The evaluated
// record's own scope is the answer, since it can only be narrower.
func TestEventScope_Redelegation(t *testing.T) {
	parentScope := &EventScope{Types: []string{"dimo.attestation", "dimo.status"}}
	chain := func(t *testing.T, parentEvents, childEvents *EventScope) (*Coverage, error) {
		t.Helper()
		r := newResolver()
		r.control(t, car, owner)
		parent := scopedGrant(parentEvents)
		parent.Redelegate = Redelegate{Mode: RedelegateAttenuated, MaxDepth: 1}
		pu := uri(owner, "insurer")
		r.put(pu, parent, day(1))

		child := delegation(insurer, marketing, Covers{Inherit: true}, AbilityRawRead)
		child.Basis = []string{pu}
		child.Events = childEvents
		cu := uri(insurer, "adjuster")
		r.put(cu, child, day(2))
		return (&Evaluator{Resolver: r}).Coverage(ctx, cu, car, day(3))
	}

	narrower := &EventScope{Types: []string{"dimo.attestation"}, Sources: []string{"did:web:relay.example"}}
	cov, err := chain(t, parentScope, narrower)
	require.NoError(t, err)
	assert.Equal(t, narrower, cov.Events, "the child's own scope, which lies inside its basis's")

	cov, err = chain(t, parentScope, parentScope)
	require.NoError(t, err)
	assert.Equal(t, parentScope, cov.Events)

	// A scoped basis cannot be redelegated without a scope: that would read
	// every event.
	_, err = chain(t, parentScope, nil)
	assert.ErrorIs(t, err, ErrNotNarrowing)

	_, err = chain(t, parentScope, &EventScope{Types: []string{"dimo.fingerprint"}})
	assert.ErrorIs(t, err, ErrNotNarrowing, "a type the basis does not list")

	_, err = chain(t, parentScope, &EventScope{Sources: []string{"did:web:relay.example"}})
	assert.ErrorIs(t, err, ErrNotNarrowing, "a scope that drops the basis's type list")

	// An unscoped basis may be redelegated with a scope.
	cov, err = chain(t, nil, narrower)
	require.NoError(t, err)
	assert.Equal(t, narrower, cov.Events)
}
