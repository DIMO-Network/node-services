package auth

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/99designs/gqlgen/graphql"
	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/internal/coverage"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant/taggranttest"
	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vektah/gqlparser/v2/gqlerror"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// tagToken holds a tag grant for telemetry and precise location, and names no
// vehicle.
var tagToken = &tokenclaims.Token{
	RegisteredClaims: jwt.RegisteredClaims{Subject: "did:web:driver.example"},
	Grants:           []tokenclaims.Grant{taggranttest.TagGrant(tokenclaims.AbilityTelemetryRead, tokenclaims.AbilityLocationPrecise)},
}

// fleetHost covers carA since it joined the tag in January, for telemetry
// only, and carB up to the day it left in June.
func fleetHost() *taggranttest.Host {
	h := &taggranttest.Host{}
	h.Cover(carA, map[string]tokenclaims.Windows{
		tokenclaims.AbilityTelemetryRead: {{Start: ts("2026-01-02T00:00:00Z")}},
	})
	h.Cover(carB, map[string]tokenclaims.Windows{
		tokenclaims.AbilityTelemetryRead:   {{Start: ts("2026-01-02T00:00:00Z"), End: ts("2026-06-01T00:00:00Z")}},
		tokenclaims.AbilityLocationPrecise: {{Start: ts("2026-01-02T00:00:00Z"), End: ts("2026-06-01T00:00:00Z")}},
	})
	return h
}

// tagCtx is ctxFor for one request that resolves tag grants against host.
func tagCtx(host *taggranttest.Host, tok *tokenclaims.Token, args map[string]any, child bool) (context.Context, map[string]any) {
	ctx, root := ctxFor(tok, args, child)
	if host != nil {
		ctx = taggranttest.With(ctx, host)
	}
	return ctx, root.Args
}

// assertUnavailable checks err is the retryable field error, and no refusal.
func assertUnavailable(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	gqlErr, ok := errors.AsType[*gqlerror.Error](err)
	require.True(t, ok, "got %T: %v", err, err)
	assert.Equal(t, errorhandler.CodeServiceUnavailable, errorhandler.ErrCode(gqlErr))
	assert.Equal(t, taggrant.UnavailableMessage, gqlErr.Message)
	assert.ErrorIs(t, err, taggrant.ErrUnavailable)
	_, unauthorized := errors.AsType[UnauthorizedError](err)
	assert.False(t, unauthorized)
}

func TestVehicleTokenCheckWithTagGrant(t *testing.T) {
	c := &Checker{}
	year := map[string]any{"from": *ts("2025-12-01T00:00:00Z"), "to": *ts("2026-12-01T00:00:00Z")}
	with := func(subject string, more map[string]any) map[string]any {
		args := map[string]any{"subject": subject}
		for k, v := range more {
			args[k] = v
		}
		return args
	}

	tests := []struct {
		name string
		host *taggranttest.Host
		args map[string]any
		// wantErr is part of the refusal expected; empty means the read passes.
		wantErr          string
		wantFrom, wantTo *time.Time
	}{
		{
			name: "a vehicle in the tag: the range is clamped to when it joined",
			host: fleetHost(), args: with(carA, year),
			wantFrom: ts("2026-01-02T00:00:00Z"), wantTo: ts("2026-12-01T00:00:00Z"),
		},
		{
			name: "a vehicle that left: the range is clamped to its leave date",
			host: fleetHost(), args: with(carB, year),
			wantFrom: ts("2026-01-02T00:00:00Z"), wantTo: ts("2026-06-01T00:00:00Z"),
		},
		{
			name: "a vehicle that left: nothing after its leave date",
			host: fleetHost(), args: with(carB, map[string]any{"from": *ts("2026-07-01T00:00:00Z"), "to": *ts("2026-08-01T00:00:00Z")}),
			wantErr: "covers nothing",
		},
		{name: "a vehicle in the tag, no range", host: fleetHost(), args: with(carA, nil)},
		{name: "a vehicle outside the tag", host: fleetHost(), args: with("did:dimo:carC", year), wantErr: "does not cover subject did:dimo:carC"},
		{name: "no resolver: a tag grant grants nothing", args: with(carA, year), wantErr: "does not cover subject"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, args := tagCtx(tt.host, tagToken, tt.args, false)
			out, err := c.VehicleTokenCheck(ctx, nil, pass)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				_, unauthorized := errors.AsType[UnauthorizedError](err)
				assert.True(t, unauthorized)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "ok", out)
			if tt.wantFrom != nil {
				assert.Equal(t, *tt.wantFrom, args["from"])
				assert.Equal(t, *tt.wantTo, args["to"])
			}
		})
	}

	t.Run("a revoked delegation covers nothing", func(t *testing.T) {
		host := fleetHost()
		host.Refuse("revoked")
		ctx, _ := tagCtx(host, tagToken, with(carA, year), false)
		_, err := c.VehicleTokenCheck(ctx, nil, pass)
		require.ErrorContains(t, err, "does not cover subject")
	})
	t.Run("the org host gives no answer: retryable, not unauthorized", func(t *testing.T) {
		host := fleetHost()
		host.SetDown(true)
		ctx, _ := tagCtx(host, tagToken, with(carA, year), false)
		called := false
		_, err := c.VehicleTokenCheck(ctx, nil, func(context.Context) (any, error) { called = true; return nil, nil })
		assertUnavailable(t, err)
		assert.False(t, called, "nothing is read")
	})
	t.Run("the resolved windows travel in the context", func(t *testing.T) {
		ctx, _ := tagCtx(fleetHost(), tagToken, with(carB, nil), false)
		_, err := c.VehicleTokenCheck(ctx, nil, func(ctx context.Context) (any, error) {
			assert.True(t, coverage.Contains(ctx, *ts("2026-03-01T00:00:00Z")))
			assert.False(t, coverage.Contains(ctx, *ts("2026-06-02T00:00:00Z")), "past the leave date")
			assert.False(t, coverage.Contains(ctx, *ts("2026-01-01T00:00:00Z")), "before it joined")
			return "ok", nil
		})
		require.NoError(t, err)
	})
	t.Run("a token that names the vehicle is judged by that grant, and nothing is asked", func(t *testing.T) {
		host := fleetHost()
		both := &tokenclaims.Token{Grants: append([]tokenclaims.Grant{
			{Subject: carA, Abilities: []string{tokenclaims.AbilityTelemetryRead}, Windows: tokenclaims.Windows{
				{Start: ts("2026-03-01T00:00:00Z"), End: ts("2026-04-01T00:00:00Z")},
			}},
		}, tagToken.Grants...)}
		ctx, args := tagCtx(host, both, with(carA, year), false)
		_, err := c.VehicleTokenCheck(ctx, nil, pass)
		require.NoError(t, err)
		assert.Equal(t, *ts("2026-03-01T00:00:00Z"), args["from"])
		assert.Equal(t, *ts("2026-04-01T00:00:00Z"), args["to"])
		assert.Empty(t, host.Asked())
	})
	t.Run("the per-vehicle token of the other tests asks nothing", func(t *testing.T) {
		host := fleetHost()
		ctx, _ := tagCtx(host, token, with(carB, nil), false)
		_, err := c.VehicleTokenCheck(ctx, nil, pass)
		require.ErrorContains(t, err, "does not cover")
		assert.Empty(t, host.Asked())
	})
}

// The ability directives judge a tag token by the resolved windows: on the
// field's own range, on a nested signal field, and at the current time.
func TestAbilityChecksWithTagGrant(t *testing.T) {
	now := *ts("2026-07-01T00:00:00Z")
	c := &Checker{Now: func() time.Time { return now }}
	telemetry := []string{tokenclaims.AbilityTelemetryRead}
	location := []string{tokenclaims.AbilityLocationPrecise}

	t.Run("the vehicle check, then an ability on a nested field, in one request", func(t *testing.T) {
		host := fleetHost()
		// As gqlgen runs it: the root field's directive clamps the root's
		// arguments, then the nested field's directive checks the clamped
		// range. Both see the same request, so the same resolver scope.
		ctx, root := ctxFor(tagToken, map[string]any{"subject": carA, "from": *ts("2025-12-01T00:00:00Z"), "to": *ts("2026-12-01T00:00:00Z")}, true)
		ctx = taggranttest.With(ctx, host)
		rootCtx := graphql.WithFieldContext(ctx, root)
		_, err := c.VehicleTokenCheck(rootCtx, nil, pass)
		require.NoError(t, err)
		assert.Equal(t, *ts("2026-01-02T00:00:00Z"), root.Args["from"])
		_, err = c.AllOfPrivilegeCheck(ctx, nil, pass, telemetry)
		require.NoError(t, err)
		_, err = c.AllOfPrivilegeCheck(ctx, nil, pass, location)
		require.ErrorContains(t, err, "does not hold location:precise", "the host gives carA telemetry only")
		_, err = c.OneOfPrivilegeCheck(ctx, nil, pass, append(location, telemetry...))
		require.NoError(t, err)
	})
	t.Run("the privilege check clamps its own range to the resolved windows", func(t *testing.T) {
		ctx, args := tagCtx(fleetHost(), tagToken, map[string]any{"subject": carB, "from": *ts("2025-12-01T00:00:00Z"), "to": *ts("2026-12-01T00:00:00Z")}, false)
		_, err := c.AllOfPrivilegeCheck(ctx, nil, pass, append(telemetry, location...))
		require.NoError(t, err)
		assert.Equal(t, *ts("2026-01-02T00:00:00Z"), args["from"])
		assert.Equal(t, *ts("2026-06-01T00:00:00Z"), args["to"])
	})
	t.Run("no range: the current time must be inside the resolved windows", func(t *testing.T) {
		host := fleetHost()
		ctx, _ := tagCtx(host, tagToken, map[string]any{"subject": carA}, true)
		_, err := c.AllOfPrivilegeCheck(ctx, nil, pass, telemetry)
		require.NoError(t, err, "carA is in the tag now")

		ctx, _ = tagCtx(host, tagToken, map[string]any{"subject": carB}, true)
		_, err = c.AllOfPrivilegeCheck(ctx, nil, pass, telemetry)
		require.ErrorContains(t, err, "not covered at the current time", "carB left in June")
	})
	t.Run("the org host gives no answer", func(t *testing.T) {
		host := fleetHost()
		host.SetDown(true)
		ctx, _ := tagCtx(host, tagToken, map[string]any{"subject": carA}, true)
		_, err := c.AllOfPrivilegeCheck(ctx, nil, pass, telemetry)
		assertUnavailable(t, err)
		_, err = c.OneOfPrivilegeCheck(ctx, nil, pass, telemetry)
		assertUnavailable(t, err)
	})
	t.Run("one request asks once for a subject, whatever its fields", func(t *testing.T) {
		host := fleetHost()
		ctx, _ := tagCtx(host, tagToken, map[string]any{"subject": carA}, true)
		for range 5 {
			_, err := c.AllOfPrivilegeCheck(ctx, nil, pass, telemetry)
			require.NoError(t, err)
		}
		assert.Len(t, host.Asked(), 1)
		assert.Equal(t, "did:web:driver.example", host.Asked()[0].Caller)
	})
}

// A token whose only grants are tag grants names no subject, so the era check
// has nothing to read: it passes the middleware, to be judged per request.
func TestEraMiddlewarePassesATagOnlyToken(t *testing.T) {
	now := eraT0
	reader := readerOf()
	inner := &recorder{}
	h := NewEraMiddleware(newEraChecker(reader, &now))(inner)

	w := serve(h, withClaim(tagToken))

	require.Equal(t, http.StatusNoContent, w.Code)
	require.True(t, inner.called)
	assert.Equal(t, tagToken.Grants, inner.claim.Grants)
	assert.Zero(t, reader.callCount(), "no control state is read for a token that names no vehicle")
}

func TestGRPCInterceptorAdmitsATagGrant(t *testing.T) {
	iss := newTestIssuer(t)
	icpt := iss.interceptor(t, nil)
	mint := func(abilities ...string) string {
		return iss.mint(t, &tokenclaims.Token{
			Confirmation: &tokenclaims.Confirmation{JKT: "thumbprint"},
			Grants:       []tokenclaims.Grant{taggranttest.TagGrant(abilities...)},
		})
	}

	claim, err := call(icpt, mint(tokenclaims.AbilityRawRead, tokenclaims.AbilityTelemetryRead))
	require.NoError(t, err)
	require.NotNil(t, claim)
	assert.Len(t, claim.TagGrants(), 1)

	_, err = call(icpt, mint(tokenclaims.AbilityTelemetryRead))
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "a tag grant without raw:read reads no raw data")
}

func TestGRPCHasRawDataAccessOverATag(t *testing.T) {
	assert.True(t, grpcHasRawDataAccess(&tokenclaims.Token{Grants: []tokenclaims.Grant{
		taggranttest.TagGrant(tokenclaims.AbilityTelemetryRead, tokenclaims.AbilityRawRead),
	}}))
	assert.False(t, grpcHasRawDataAccess(&tokenclaims.Token{Grants: []tokenclaims.Grant{
		taggranttest.TagGrant(tokenclaims.AbilityTelemetryRead),
	}}))
}
