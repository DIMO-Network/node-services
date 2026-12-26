package graph

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/internal/graph/model"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant/taggranttest"
	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tagTime(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return &t
}

var (
	tagJoined = tagTime("2026-01-02T00:00:00Z")
	tagLeft   = tagTime("2026-06-01T00:00:00Z")
)

// tagCtx is one request with a token holding a tag grant for abilities, whose
// tag grants are resolved against host; a nil host is a dq with no resolver.
func tagCtx(host *taggranttest.Host, abilities ...string) context.Context {
	ctx := ctxWithToken(taggranttest.TagGrant(abilities...))
	ctx.Value(ClaimsContextKey{}).(*tokenclaims.Token).Subject = "did:web:driver.example"
	if host != nil {
		ctx = taggranttest.With(ctx, host)
	}
	return ctx
}

func TestCloudEventsWithTagGrant(t *testing.T) {
	raw, docs := tokenclaims.AbilityRawRead, tokenclaims.AbilityDocumentsRead
	leftInJune := tokenclaims.Windows{{Start: tagJoined, End: tagLeft}}
	attestations := &tokenclaims.EventScope{Types: []string{"dimo.attestation"}}

	tests := []struct {
		name   string
		setup  func(*taggranttest.Host)
		noHost bool
		filter *model.CloudEventFilter
		// wantErr is part of the refusal; wantCode its code.
		wantErr, wantCode string
		wantAfter         *time.Time
		wantBefore        *time.Time
		wantTypes         []string
	}{
		{
			name: "a vehicle that left: an open filter is bounded by its time in the tag",
			setup: func(h *taggranttest.Host) {
				h.Cover(scopeCar, map[string]tokenclaims.Windows{raw: leftInJune})
			},
			wantAfter: tagJoined, wantBefore: tagLeft,
		},
		{
			name: "a filter is narrowed to the resolved windows",
			setup: func(h *taggranttest.Host) {
				h.Cover(scopeCar, map[string]tokenclaims.Windows{raw: leftInJune})
			},
			filter:    &model.CloudEventFilter{After: tagTime("2026-03-01T00:00:00Z"), Before: tagTime("2026-09-01T00:00:00Z")},
			wantAfter: tagTime("2026-03-01T00:00:00Z"), wantBefore: tagLeft,
		},
		{
			name: "a filter past the leave date reads nothing",
			setup: func(h *taggranttest.Host) {
				h.Cover(scopeCar, map[string]tokenclaims.Windows{raw: leftInJune})
			},
			filter:  &model.CloudEventFilter{After: tagTime("2026-07-01T00:00:00Z")},
			wantErr: "covers nothing", wantCode: errorhandler.CodeUnauthorized,
		},
		{
			name: "the event scope of the answer narrows the read",
			setup: func(h *taggranttest.Host) {
				h.CoverWith(&taggrant.Coverage{Vehicle: scopeCar, Events: attestations, Historical: map[string]tokenclaims.Windows{raw: leftInJune}})
			},
			wantAfter: tagJoined, wantBefore: tagLeft, wantTypes: attestations.Types,
		},
		{
			name: "documents:read alone serves a documents filter only",
			setup: func(h *taggranttest.Host) {
				h.Cover(scopeCar, map[string]tokenclaims.Windows{docs: leftInJune})
			},
			wantErr: errNoPermission, wantCode: errorhandler.CodeUnauthorized,
		},
		{
			name:    "a vehicle outside the tag",
			setup:   func(*taggranttest.Host) {},
			wantErr: errNoAccessToSubject, wantCode: errorhandler.CodeUnauthorized,
		},
		{
			name:    "a revoked delegation",
			setup:   func(h *taggranttest.Host) { h.Refuse("revoked") },
			wantErr: errNoAccessToSubject, wantCode: errorhandler.CodeUnauthorized,
		},
		{
			name:    "the org host gives no answer: retryable",
			setup:   func(h *taggranttest.Host) { h.SetDown(true) },
			wantErr: taggrant.UnavailableMessage, wantCode: errorhandler.CodeServiceUnavailable,
		},
		{
			name:    "no resolver: a tag grant grants nothing",
			noHost:  true,
			wantErr: errNoAccessToSubject, wantCode: errorhandler.CodeUnauthorized,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var host *taggranttest.Host
			if !tt.noHost {
				host = &taggranttest.Host{}
				tt.setup(host)
			}
			opts, err := (&queryResolver{}).requireSubjectOptsByDID(tagCtx(host, raw, docs), scopeCar, tt.filter)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.True(t, errorhandler.IsErrCode(err, tt.wantCode), "want code %s, got %v", tt.wantCode, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, []string{scopeCar}, opts.GetSubject().GetIn())
			assert.Equal(t, *tt.wantAfter, opts.GetAfter().AsTime())
			assert.Equal(t, *tt.wantBefore, opts.GetBefore().AsTime())
			assert.Equal(t, tt.wantTypes, opts.GetType().GetIn())
		})
	}
}

// The per-signal filter of the latest, snapshot and summary reads holds what
// the tag grant resolves to at the current time.
func TestAbilitiesFromCtxWithTagGrant(t *testing.T) {
	telemetry, location := tokenclaims.AbilityTelemetryRead, tokenclaims.AbilityLocationPrecise
	host := &taggranttest.Host{}
	host.Cover(scopeCar, map[string]tokenclaims.Windows{telemetry: {{Start: tagJoined}}})
	host.Cover("did:dimo:left", map[string]tokenclaims.Windows{telemetry: {{Start: tagJoined, End: tagLeft}}})

	ctx := tagCtx(host, telemetry, location)
	holds := abilitiesFromCtx(ctx, scopeCar)
	assert.True(t, holds(telemetry))
	assert.False(t, holds(location), "the host gives telemetry only")
	assert.False(t, abilitiesFromCtx(ctx, "did:dimo:left")(telemetry), "it left the tag: not readable now")
	assert.False(t, abilitiesFromCtx(ctx, "did:dimo:other")(telemetry))
	assert.False(t, abilitiesFromCtx(tagCtx(nil, telemetry), scopeCar)(telemetry), "no resolver")

	down := &taggranttest.Host{}
	down.SetDown(true)
	assert.False(t, abilitiesFromCtx(tagCtx(down, telemetry), scopeCar)(telemetry), "no answer holds nothing")
}

func TestTagVehicles(t *testing.T) {
	telemetry, location := tokenclaims.AbilityTelemetryRead, tokenclaims.AbilityLocationPrecise
	page := &taggrant.TagPage{
		Tag: taggranttest.Tag, Delegation: taggranttest.Delegation, Abilities: []string{telemetry, location},
		Next: "did:dimo:left",
		Vehicles: []taggrant.Coverage{
			{Vehicle: scopeCar, Historical: map[string]tokenclaims.Windows{telemetry: {{Start: tagJoined}}, tokenclaims.AbilityRawRead: {{}}}},
			{Vehicle: "did:dimo:left", Historical: map[string]tokenclaims.Windows{
				telemetry: {{Start: tagJoined, End: tagLeft}}, location: {{Start: tagJoined, End: tagLeft}},
			}},
		},
	}
	resolver := &queryResolver{}

	t.Run("a page of the tag's vehicles with their windows", func(t *testing.T) {
		host := &taggranttest.Host{}
		host.SetPage(page)
		got, err := resolver.TagVehicles(tagCtx(host, telemetry, location), taggranttest.Tag, nil, ptr(scopeCar), ptr(2))
		require.NoError(t, err)
		assert.Equal(t, &model.TagVehiclesPage{
			Tag: taggranttest.Tag, Delegation: taggranttest.Delegation, Next: ptr("did:dimo:left"), Unread: []string{},
			Vehicles: []*model.TagVehicle{
				{Subject: scopeCar, Abilities: []*model.TagVehicleAbility{
					{Ability: telemetry, Windows: []*model.TagWindow{{From: tagJoined}}},
				}},
				{Subject: "did:dimo:left", Abilities: []*model.TagVehicleAbility{
					{Ability: location, Windows: []*model.TagWindow{{From: tagJoined, To: tagLeft}}},
					{Ability: telemetry, Windows: []*model.TagWindow{{From: tagJoined, To: tagLeft}}},
				}},
			},
		}, got)
		require.Len(t, host.TagAsked(), 1)
		assert.Equal(t, taggrant.TagRequest{
			Delegation: taggranttest.Delegation, Caller: "did:web:driver.example", Tag: taggranttest.Tag,
			Abilities: []string{telemetry, location}, After: scopeCar, Limit: 2,
		}, host.TagAsked()[0])
	})
	t.Run("the last page has no cursor, and the default limit is asked for", func(t *testing.T) {
		host := &taggranttest.Host{}
		got, err := resolver.TagVehicles(tagCtx(host, telemetry), taggranttest.Tag, nil, nil, nil)
		require.NoError(t, err)
		assert.Nil(t, got.Next)
		assert.Empty(t, got.Vehicles)
		assert.NotNil(t, got.Vehicles)
		assert.Equal(t, defaultTagVehiclesLimit, host.TagAsked()[0].Limit)
	})

	other := "at://did:web:fleet.example/network.dimo.org.tag/east"
	tests := []struct {
		name     string
		ctx      func() context.Context
		tag      string
		limit    *int
		wantCode string
		wantErr  string
	}{
		{name: "no token", ctx: func() context.Context { return taggranttest.With(context.Background(), &taggranttest.Host{}) }, tag: taggranttest.Tag,
			wantCode: errorhandler.CodeUnauthorized, wantErr: errNoTokenClaims},
		{name: "a token with no tag grant", ctx: func() context.Context {
			return taggranttest.With(ctxWithToken(tokenclaims.Grant{Subject: scopeCar, Abilities: []string{telemetry}, Windows: tokenclaims.Windows{{}}}), &taggranttest.Host{})
		}, tag: taggranttest.Tag, wantCode: errorhandler.CodeUnauthorized, wantErr: "holds no tag grant"},
		{name: "a tag grant for another tag", ctx: func() context.Context { return tagCtx(&taggranttest.Host{}, telemetry) }, tag: other,
			wantCode: errorhandler.CodeUnauthorized, wantErr: "holds no tag grant"},
		{name: "no resolver", ctx: func() context.Context { return tagCtx(nil, telemetry) }, tag: taggranttest.Tag,
			wantCode: errorhandler.CodeUnauthorized, wantErr: "not served here"},
		{name: "a revoked delegation", ctx: func() context.Context {
			h := &taggranttest.Host{}
			h.Refuse("revoked")
			return tagCtx(h, telemetry)
		}, tag: taggranttest.Tag, wantCode: errorhandler.CodeUnauthorized, wantErr: "revoked"},
		{name: "the org host gives no answer", ctx: func() context.Context {
			h := &taggranttest.Host{}
			h.SetDown(true)
			return tagCtx(h, telemetry)
		}, tag: taggranttest.Tag, wantCode: errorhandler.CodeServiceUnavailable, wantErr: taggrant.UnavailableMessage},
		{name: "limit zero", ctx: func() context.Context { return tagCtx(&taggranttest.Host{}, telemetry) }, tag: taggranttest.Tag, limit: ptr(0),
			wantCode: errorhandler.CodeBadRequest, wantErr: "limit must be from 1 to 1000"},
		{name: "limit too large", ctx: func() context.Context { return tagCtx(&taggranttest.Host{}, telemetry) }, tag: taggranttest.Tag, limit: ptr(1001),
			wantCode: errorhandler.CodeBadRequest, wantErr: "limit must be from 1 to 1000"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := resolver.TagVehicles(tt.ctx(), tt.tag, nil, nil, tt.limit)
			require.ErrorContains(t, err, tt.wantErr)
			assert.True(t, errorhandler.IsErrCode(err, tt.wantCode), "want code %s, got %v", tt.wantCode, err)
		})
	}

	t.Run("one tag under two delegations must name one", func(t *testing.T) {
		host := &taggranttest.Host{}
		second := taggranttest.TagGrant(location)
		second.Delegation = "at://did:web:fleet.example/network.dimo.delegation/other"
		ctx := taggranttest.With(ctxWithToken(taggranttest.TagGrant(telemetry), second), host)
		_, err := resolver.TagVehicles(ctx, taggranttest.Tag, nil, nil, nil)
		require.ErrorContains(t, err, second.Delegation)
		assert.True(t, errorhandler.IsErrCode(err, errorhandler.CodeBadRequest))

		got, err := resolver.TagVehicles(ctx, taggranttest.Tag, &second.Delegation, nil, nil)
		require.NoError(t, err)
		assert.Equal(t, second.Delegation, got.Delegation)
	})
}
