package rpc

import (
	"context"
	"testing"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant/taggranttest"
	"github.com/DIMO-Network/node-services/dq/pkg/grpc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// tagCtx is one RPC whose token holds a tag grant for abilities, resolved
// against host; a nil host is a dq with no resolver.
func tagCtx(host *taggranttest.Host, abilities ...string) context.Context {
	ctx := ctxWithGrants(taggranttest.TagGrant(abilities...))
	if host != nil {
		ctx = taggranttest.With(ctx, host)
	}
	return ctx
}

func TestAuthorizeSubjectWithTagGrant(t *testing.T) {
	s := NewServer(emptyEventService{})
	raw := tokenclaims.AbilityRawRead
	leftInJune := tokenclaims.Windows{{Start: ts("2026-01-02T00:00:00Z"), End: ts("2026-06-01T00:00:00Z")}}
	fleet := func() *taggranttest.Host {
		h := &taggranttest.Host{}
		h.Cover(authSubjA, map[string]tokenclaims.Windows{raw: leftInJune})
		h.CoverWith(&taggrant.Coverage{Vehicle: authSubjB, Events: attestationsOnly, Historical: map[string]tokenclaims.Windows{
			raw: {{Start: ts("2026-01-02T00:00:00Z")}},
		}})
		return h
	}

	t.Run("a vehicle of the tag is read inside the resolved windows", func(t *testing.T) {
		ws, scope, err := s.authorizeSubject(tagCtx(fleet(), raw), authSubjA)
		require.NoError(t, err)
		assert.Equal(t, leftInJune, ws)
		assert.Nil(t, scope)
	})
	t.Run("the event scope of the answer is returned", func(t *testing.T) {
		_, scope, err := s.authorizeSubject(tagCtx(fleet(), raw), authSubjB)
		require.NoError(t, err)
		assert.Equal(t, attestationsOnly, scope)
	})
	t.Run("a vehicle outside the tag is denied", func(t *testing.T) {
		_, _, err := s.authorizeSubject(tagCtx(fleet(), raw), "did:dimo:vehicleC")
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	})
	t.Run("a tag grant without raw:read is denied", func(t *testing.T) {
		host := fleet()
		_, _, err := s.authorizeSubject(tagCtx(host, tokenclaims.AbilityTelemetryRead), authSubjA)
		assert.Equal(t, codes.PermissionDenied, status.Code(err), "the host is not believed for an ability the grant does not list")
	})
	t.Run("a revoked delegation is denied", func(t *testing.T) {
		host := fleet()
		host.Refuse("revoked")
		_, _, err := s.authorizeSubject(tagCtx(host, raw), authSubjA)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	})
	t.Run("no resolver: denied", func(t *testing.T) {
		_, _, err := s.authorizeSubject(tagCtx(nil, raw), authSubjA)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	})
	t.Run("the org host gives no answer: Unavailable, which a client retries", func(t *testing.T) {
		host := fleet()
		host.SetDown(true)
		_, _, err := s.authorizeSubject(tagCtx(host, raw), authSubjA)
		assert.Equal(t, codes.Unavailable, status.Code(err))
		assert.Equal(t, taggrant.UnavailableMessage, status.Convert(err).Message())
		assert.Equal(t, err, maskError(err), "the caller is told to retry: the message is not masked")
	})
}

func TestAuthorizeOptsClampToTheTagGrant(t *testing.T) {
	s := NewServer(emptyEventService{})
	raw := tokenclaims.AbilityRawRead
	host := &taggranttest.Host{}
	host.Cover(authSubjA, map[string]tokenclaims.Windows{raw: {{Start: ts("2026-01-02T00:00:00Z"), End: ts("2026-06-01T00:00:00Z")}}})

	t.Run("advanced options", func(t *testing.T) {
		opts := &grpc.AdvancedSearchOptions{Subject: &grpc.StringFilterOption{In: []string{authSubjA}}, Before: timestamppb.New(*ts("2026-09-01T00:00:00Z"))}
		require.NoError(t, s.authorizeAdvancedOpts(tagCtx(host, raw), opts))
		assert.Equal(t, *ts("2026-01-02T00:00:00Z"), opts.After.AsTime())
		assert.Equal(t, *ts("2026-06-01T00:00:00Z"), opts.Before.AsTime())
	})
	t.Run("plain options", func(t *testing.T) {
		opts := &grpc.SearchOptions{Subject: wrapperspb.String(authSubjA)}
		require.NoError(t, s.authorizeOpts(tagCtx(host, raw), opts))
		assert.Equal(t, *ts("2026-01-02T00:00:00Z"), opts.After.AsTime())
		assert.Equal(t, *ts("2026-06-01T00:00:00Z"), opts.Before.AsTime())
	})
	t.Run("past the leave date", func(t *testing.T) {
		opts := &grpc.SearchOptions{Subject: wrapperspb.String(authSubjA), After: timestamppb.New(*ts("2026-07-01T00:00:00Z"))}
		assert.Equal(t, codes.PermissionDenied, status.Code(s.authorizeOpts(tagCtx(host, raw), opts)))
	})
	t.Run("a vehicle outside the tag beside one inside", func(t *testing.T) {
		opts := &grpc.AdvancedSearchOptions{Subject: &grpc.StringFilterOption{In: []string{authSubjA, authSubjB}}}
		assert.Equal(t, codes.PermissionDenied, status.Code(s.authorizeAdvancedOpts(tagCtx(host, raw), opts)))
	})
}
