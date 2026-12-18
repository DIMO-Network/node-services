package graph

import (
	"context"
	"testing"
	"time"

	"github.com/99designs/gqlgen/graphql"
	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/internal/graph/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const scopeCar = "did:dimo:car"

func ptr[T any](v T) *T { return &v }

// ctxWithToken is a request context carrying a validated token with grants.
func ctxWithToken(grants ...tokenclaims.Grant) context.Context {
	ctx := graphql.WithOperationContext(context.Background(), &graphql.OperationContext{})
	ctx = graphql.WithFieldContext(ctx, &graphql.FieldContext{})
	return context.WithValue(ctx, ClaimsContextKey{}, &tokenclaims.Token{Grants: grants})
}

func optsFor(t *testing.T, ctx context.Context, filter *model.CloudEventFilter) (types, sources, ids []string, err error) {
	t.Helper()
	opts, err := (&queryResolver{}).requireSubjectOptsByDID(ctx, scopeCar, filter)
	if err != nil {
		return nil, nil, nil, err
	}
	require.Equal(t, []string{scopeCar}, opts.GetSubject().GetIn())
	return opts.GetType().GetIn(), opts.GetSource().GetIn(), opts.GetId().GetIn(), nil
}

func TestCloudEventsUnscopedGrantReadsEverything(t *testing.T) {
	ctx := ctxWithToken(tokenclaims.Grant{Subject: scopeCar, Abilities: []string{tokenclaims.AbilityRawRead}, Windows: tokenclaims.Windows{{}}})
	types, sources, ids, err := optsFor(t, ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, types)
	assert.Empty(t, sources)
	assert.Empty(t, ids)
}

func TestCloudEventsNarrowToEventScope(t *testing.T) {
	scope := &tokenclaims.EventScope{Types: []string{"dimo.attestation", "dimo.status"}, Sources: []string{"did:web:relay.example"}}
	ctx := ctxWithToken(tokenclaims.Grant{Subject: scopeCar, Abilities: []string{tokenclaims.AbilityRawRead}, Windows: tokenclaims.Windows{{}}, Events: scope})

	t.Run("no filter reads what the grant covers", func(t *testing.T) {
		types, sources, ids, err := optsFor(t, ctx, nil)
		require.NoError(t, err)
		assert.Equal(t, scope.Types, types)
		assert.Equal(t, scope.Sources, sources)
		assert.Empty(t, ids)
	})
	t.Run("a filter inside the scope stays as asked", func(t *testing.T) {
		types, sources, ids, err := optsFor(t, ctx, &model.CloudEventFilter{Type: ptr("dimo.status"), ID: ptr("evt-1")})
		require.NoError(t, err)
		assert.Equal(t, []string{"dimo.status"}, types)
		assert.Equal(t, scope.Sources, sources)
		assert.Equal(t, []string{"evt-1"}, ids)
	})
	t.Run("a type outside the scope is refused", func(t *testing.T) {
		_, _, _, err := optsFor(t, ctx, &model.CloudEventFilter{Types: []string{"dimo.status", "dimo.fingerprint"}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), `type "dimo.fingerprint"`)
	})
	t.Run("a source outside the scope is refused", func(t *testing.T) {
		_, _, _, err := optsFor(t, ctx, &model.CloudEventFilter{Source: ptr("did:web:other.example")})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "source")
	})
}

func TestCloudEventsPinnedToIDs(t *testing.T) {
	ctx := ctxWithToken(tokenclaims.Grant{Subject: scopeCar, Abilities: []string{tokenclaims.AbilityRawRead}, Windows: tokenclaims.Windows{{}},
		Events: &tokenclaims.EventScope{IDs: []string{"evt-1", "evt-2"}}})

	_, _, ids, err := optsFor(t, ctx, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"evt-1", "evt-2"}, ids)

	_, _, _, err = optsFor(t, ctx, &model.CloudEventFilter{ID: ptr("evt-3")})
	assert.Error(t, err)
}

// The scope and the windows both hold: a scoped grant's time bounds still clamp.
func TestCloudEventsScopeAndWindows(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ctx := ctxWithToken(tokenclaims.Grant{Subject: scopeCar, Abilities: []string{tokenclaims.AbilityRawRead},
		Windows: tokenclaims.Windows{{Start: &start}}, Events: &tokenclaims.EventScope{Types: []string{"dimo.attestation"}}})

	opts, err := (&queryResolver{}).requireSubjectOptsByDID(ctx, scopeCar, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{"dimo.attestation"}, opts.GetType().GetIn())
	require.NotNil(t, opts.After)
	assert.Equal(t, start, opts.After.AsTime())
}

// documents:read serves document types only. Under a scope naming document
// types, a filter that names none is narrowed to them first, and so is served.
func TestCloudEventsScopedDocumentsRead(t *testing.T) {
	registration := "dimo.document.vehicle.registration"
	ctx := ctxWithToken(tokenclaims.Grant{Subject: scopeCar, Abilities: []string{tokenclaims.AbilityDocumentsRead}, Windows: tokenclaims.Windows{{}},
		Events: &tokenclaims.EventScope{Types: []string{registration}}})

	types, _, _, err := optsFor(t, ctx, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{registration}, types)

	_, _, _, err = optsFor(t, ctx, &model.CloudEventFilter{Type: ptr("dimo.document.thing.definition")})
	require.Error(t, err, "a document, but not one the grant covers")
	assert.Contains(t, err.Error(), "does not cover")

	// Scoped by source only, documents:read still needs the caller to ask for
	// documents: the scope does not turn it into raw:read.
	bySource := ctxWithToken(tokenclaims.Grant{Subject: scopeCar, Abilities: []string{tokenclaims.AbilityDocumentsRead}, Windows: tokenclaims.Windows{{}},
		Events: &tokenclaims.EventScope{Sources: []string{"did:web:relay.example"}}})
	_, _, _, err = optsFor(t, bySource, nil)
	require.Error(t, err)
	types, sources, _, err := optsFor(t, bySource, &model.CloudEventFilter{Type: ptr(registration)})
	require.NoError(t, err)
	assert.Equal(t, []string{registration}, types)
	assert.Equal(t, []string{"did:web:relay.example"}, sources)
}

// A scoped grant reads cloud events, not decoded data: the checks that guard
// signals ask Holds, which does not see it.
func TestScopedGrantUnlocksNoSignal(t *testing.T) {
	ctx := ctxWithToken(tokenclaims.Grant{Subject: scopeCar, Abilities: []string{tokenclaims.AbilityRawRead}, Windows: tokenclaims.Windows{{}},
		Events: &tokenclaims.EventScope{Types: []string{"dimo.attestation"}}})
	assert.False(t, abilitiesFromCtx(ctx, scopeCar)(tokenclaims.AbilityRawRead))

	full := ctxWithToken(tokenclaims.Grant{Subject: scopeCar, Abilities: []string{tokenclaims.AbilityRawRead}, Windows: tokenclaims.Windows{{}}})
	assert.True(t, abilitiesFromCtx(full, scopeCar)(tokenclaims.AbilityRawRead))
}
