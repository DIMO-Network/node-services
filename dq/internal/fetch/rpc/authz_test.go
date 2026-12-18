package rpc

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/internal/auth"
	"github.com/DIMO-Network/node-services/dq/pkg/eventrepo"
	"github.com/DIMO-Network/node-services/dq/pkg/grpc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	authSubjA = "did:dimo:vehicleA"
	authSubjB = "did:dimo:vehicleB"
)

func ts(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return &t
}

// ctxWithGrants returns a context carrying a validated DQ claim with the given
// grants, as the gRPC auth interceptor would set after validating the token.
func ctxWithGrants(grants ...tokenclaims.Grant) context.Context {
	return context.WithValue(context.Background(), auth.DQClaimContextKey{},
		&auth.DQClaim{Token: tokenclaims.Token{Grants: grants}})
}

// ctxWithSubject is a token holding raw:read for subject with no window.
func ctxWithSubject(subject string) context.Context {
	return ctxWithGrants(tokenclaims.Grant{Subject: subject, Abilities: []string{tokenclaims.AbilityRawRead}})
}

func TestAuthorizeSubject(t *testing.T) {
	s := NewServer(emptyEventService{})
	t.Run("own subject allowed", func(t *testing.T) {
		ws, scope, err := s.authorizeSubject(ctxWithSubject(authSubjA), authSubjA)
		require.NoError(t, err)
		assert.Nil(t, ws)
		assert.Nil(t, scope)
	})
	t.Run("a scoped grant is allowed, with its scope", func(t *testing.T) {
		ctx := ctxWithGrants(tokenclaims.Grant{Subject: authSubjA, Abilities: []string{tokenclaims.AbilityRawRead}, Events: attestationsOnly})
		_, scope, err := s.authorizeSubject(ctx, authSubjA)
		require.NoError(t, err)
		assert.Equal(t, attestationsOnly, scope)
	})
	t.Run("other vehicle denied", func(t *testing.T) {
		_, _, err := s.authorizeSubject(ctxWithSubject(authSubjA), authSubjB)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	})
	t.Run("subject held without raw:read denied", func(t *testing.T) {
		ctx := ctxWithGrants(tokenclaims.Grant{Subject: authSubjA, Abilities: []string{tokenclaims.AbilityTelemetryRead}})
		_, _, err := s.authorizeSubject(ctx, authSubjA)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	})
	t.Run("empty subject denied", func(t *testing.T) {
		_, _, err := s.authorizeSubject(ctxWithSubject(authSubjA), "")
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	})
	t.Run("no claim unauthenticated", func(t *testing.T) {
		_, _, err := s.authorizeSubject(context.Background(), authSubjA)
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
	})
}

func TestAuthorizeAdvancedOptsClampsToWindows(t *testing.T) {
	s := NewServer(emptyEventService{})
	ctx := ctxWithGrants(tokenclaims.Grant{
		Subject: authSubjA, Abilities: []string{tokenclaims.AbilityRawRead},
		Windows: tokenclaims.Windows{
			{Start: ts("2026-01-01T00:00:00Z"), End: ts("2026-02-01T00:00:00Z")},
			{Start: ts("2026-03-01T00:00:00Z")},
		},
	})

	t.Run("unbounded request is bounded by coverage", func(t *testing.T) {
		opts := &grpc.AdvancedSearchOptions{Subject: &grpc.StringFilterOption{In: []string{authSubjA}}, After: timestamppb.New(*ts("2026-03-10T00:00:00Z"))}
		require.NoError(t, s.authorizeAdvancedOpts(ctx, opts))
		assert.Equal(t, *ts("2026-03-10T00:00:00Z"), opts.After.AsTime())
		assert.Nil(t, opts.Before)
	})
	t.Run("request is narrowed", func(t *testing.T) {
		opts := &grpc.AdvancedSearchOptions{Subject: &grpc.StringFilterOption{In: []string{authSubjA}},
			After: timestamppb.New(*ts("2025-12-01T00:00:00Z")), Before: timestamppb.New(*ts("2026-01-15T00:00:00Z"))}
		require.NoError(t, s.authorizeAdvancedOpts(ctx, opts))
		assert.Equal(t, *ts("2026-01-01T00:00:00Z"), opts.After.AsTime())
		assert.Equal(t, *ts("2026-01-15T00:00:00Z"), opts.Before.AsTime())
	})
	t.Run("the gap is denied", func(t *testing.T) {
		opts := &grpc.AdvancedSearchOptions{Subject: &grpc.StringFilterOption{In: []string{authSubjA}},
			After: timestamppb.New(*ts("2026-02-01T00:00:00Z")), Before: timestamppb.New(*ts("2026-03-01T00:00:00Z"))}
		assert.Equal(t, codes.PermissionDenied, status.Code(s.authorizeAdvancedOpts(ctx, opts)))
	})
	t.Run("straddling the gap is denied", func(t *testing.T) {
		opts := &grpc.AdvancedSearchOptions{Subject: &grpc.StringFilterOption{In: []string{authSubjA}}}
		assert.Equal(t, codes.PermissionDenied, status.Code(s.authorizeAdvancedOpts(ctx, opts)))
	})
	t.Run("NotIn cannot widen the read", func(t *testing.T) {
		opts := &grpc.AdvancedSearchOptions{Subject: &grpc.StringFilterOption{In: []string{authSubjA}, NotIn: []string{authSubjB}}, After: timestamppb.New(*ts("2026-03-10T00:00:00Z"))}
		require.NoError(t, s.authorizeAdvancedOpts(ctx, opts))
		assert.Equal(t, []string{authSubjA}, opts.Subject.In)
		assert.Empty(t, opts.Subject.NotIn)
	})
}

// TestListCloudEvents_CrossSubjectDenied is the F1 regression at the RPC layer: a token
// for vehicle A must not read vehicle B's events; an own-subject request passes authz.
func TestListCloudEvents_CrossSubjectDenied(t *testing.T) {
	s := NewServer(emptyEventService{})

	_, err := s.ListCloudEvents(ctxWithSubject(authSubjA), &grpc.ListCloudEventsRequest{
		AdvancedOptions: &grpc.AdvancedSearchOptions{Subject: &grpc.StringFilterOption{In: []string{authSubjB}}},
	})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "token A must not read subject B")

	_, err = s.ListCloudEvents(ctxWithSubject(authSubjA), &grpc.ListCloudEventsRequest{
		AdvancedOptions: &grpc.AdvancedSearchOptions{Subject: &grpc.StringFilterOption{In: []string{authSubjA}}},
	})
	assert.Equal(t, codes.NotFound, status.Code(err), "own-subject request passes authz and reaches the empty backend")
}

// TestListCloudEventsFromIndex_CrossSubjectDenied proves each index's subject is authorized.
func TestListCloudEventsFromIndex_CrossSubjectDenied(t *testing.T) {
	_, err := NewServer(emptyEventService{}).ListCloudEventsFromIndex(ctxWithSubject(authSubjA),
		&grpc.ListCloudEventsFromKeysRequest{
			Indexes: []*grpc.CloudEventIndex{
				{Data: &grpc.ObjectInfo{Key: "cloudevent/blobs/x"}, Header: &grpc.CloudEventHeader{Subject: authSubjB}},
			},
		})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "a crafted index for subject B must be rejected")
}

// fixedEventService answers index reads with fixed events.
type fixedEventService struct {
	emptyEventService
	events []cloudevent.RawEvent
}

func (f fixedEventService) ListCloudEventsFromIndexes(context.Context, []cloudevent.CloudEvent[eventrepo.ObjectInfo]) ([]cloudevent.RawEvent, error) {
	return f.events, nil
}

// TestListCloudEventsFromIndex_WindowsBindTheFetchedEvents: the lake resolves an
// index by (subject, id) and the header's time is the caller's to write, so an
// id kept from an older token reads an event outside this token's windows
// unless the fetched events themselves are checked.
func TestListCloudEventsFromIndex_WindowsBindTheFetchedEvents(t *testing.T) {
	ctx := ctxWithGrants(tokenclaims.Grant{Subject: authSubjA, Abilities: []string{tokenclaims.AbilityRawRead},
		Windows: tokenclaims.Windows{{Start: ts("2026-01-01T00:00:00Z"), End: ts("2026-02-01T00:00:00Z")}}})
	event := func(at string) cloudevent.RawEvent {
		var e cloudevent.RawEvent
		e.Subject, e.Time = authSubjA, *ts(at)
		return e
	}
	req := &grpc.ListCloudEventsFromKeysRequest{Indexes: []*grpc.CloudEventIndex{{
		Data:   &grpc.ObjectInfo{Key: "cloudevent/blobs/x"},
		Header: &grpc.CloudEventHeader{Subject: authSubjA, Time: timestamppb.New(*ts("2026-01-15T00:00:00Z"))},
	}}}

	got, err := NewServer(fixedEventService{events: []cloudevent.RawEvent{event("2026-01-15T00:00:00Z")}}).ListCloudEventsFromIndex(ctx, req)
	require.NoError(t, err)
	assert.Len(t, got.GetCloudEvents(), 1)

	_, err = NewServer(fixedEventService{events: []cloudevent.RawEvent{event("2025-06-01T00:00:00Z")}}).ListCloudEventsFromIndex(ctx, req)
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "the header claimed January; the event is from June")
}

// attestationsOnly is a grant's event scope: attestations a relay wrote.
var attestationsOnly = &tokenclaims.EventScope{Types: []string{"dimo.attestation"}, Sources: []string{"did:web:relay.example"}}

// ctxScoped is a token holding raw:read for subject A under attestationsOnly.
func ctxScoped() context.Context {
	return ctxWithGrants(tokenclaims.Grant{Subject: authSubjA, Abilities: []string{tokenclaims.AbilityRawRead}, Events: attestationsOnly})
}

func TestAuthorizeAdvancedOptsNarrowsToEventScope(t *testing.T) {
	s := NewServer(emptyEventService{})
	subject := func() *grpc.StringFilterOption { return &grpc.StringFilterOption{In: []string{authSubjA}} }

	t.Run("an open filter is pinned to the scope", func(t *testing.T) {
		opts := &grpc.AdvancedSearchOptions{Subject: subject()}
		require.NoError(t, s.authorizeAdvancedOpts(ctxScoped(), opts))
		assert.Equal(t, attestationsOnly.Types, opts.Type.In)
		assert.Equal(t, attestationsOnly.Sources, opts.Source.In)
		assert.Nil(t, opts.Id)
	})
	t.Run("a type outside the scope is denied", func(t *testing.T) {
		opts := &grpc.AdvancedSearchOptions{Subject: subject(), Type: &grpc.StringFilterOption{In: []string{"dimo.status"}}}
		assert.Equal(t, codes.PermissionDenied, status.Code(s.authorizeAdvancedOpts(ctxScoped(), opts)))
	})
	t.Run("an or clause cannot read around the scope", func(t *testing.T) {
		opts := &grpc.AdvancedSearchOptions{Subject: subject(), Type: &grpc.StringFilterOption{
			In: []string{"dimo.attestation"}, Or: []*grpc.StringFilterOption{{In: []string{"dimo.status"}}}}}
		assert.Equal(t, codes.PermissionDenied, status.Code(s.authorizeAdvancedOpts(ctxScoped(), opts)))
	})
	t.Run("subjects under different scopes are fetched separately", func(t *testing.T) {
		ctx := ctxWithGrants(
			tokenclaims.Grant{Subject: authSubjA, Abilities: []string{tokenclaims.AbilityRawRead}, Events: attestationsOnly},
			tokenclaims.Grant{Subject: authSubjB, Abilities: []string{tokenclaims.AbilityRawRead}},
		)
		opts := &grpc.AdvancedSearchOptions{Subject: &grpc.StringFilterOption{In: []string{authSubjA, authSubjB}}}
		assert.Equal(t, codes.PermissionDenied, status.Code(s.authorizeAdvancedOpts(ctx, opts)))
	})
}

func TestAuthorizeOptsNarrowsToEventScope(t *testing.T) {
	s := NewServer(emptyEventService{})

	opts := &grpc.SearchOptions{Subject: wrapperspb.String(authSubjA)}
	require.NoError(t, s.authorizeOpts(ctxScoped(), opts))
	assert.Equal(t, "dimo.attestation", opts.Type.GetValue())
	assert.Equal(t, "did:web:relay.example", opts.Source.GetValue())

	opts = &grpc.SearchOptions{Subject: wrapperspb.String(authSubjA), Source: wrapperspb.String("did:web:other.example")}
	assert.Equal(t, codes.PermissionDenied, status.Code(s.authorizeOpts(ctxScoped(), opts)))
}

// TestListCloudEventsFromIndex_EventScopeBindsTheFetchedEvents: an index is
// resolved by (subject, id) and its header is the caller's to write, so the
// scope is checked against the event that came back, not the one described.
func TestListCloudEventsFromIndex_EventScopeBindsTheFetchedEvents(t *testing.T) {
	event := func(eventType, source string) cloudevent.RawEvent {
		var e cloudevent.RawEvent
		e.Subject, e.Type, e.Source, e.ID = authSubjA, eventType, source, "evt-1"
		return e
	}
	req := &grpc.ListCloudEventsFromKeysRequest{Indexes: []*grpc.CloudEventIndex{{
		Data:   &grpc.ObjectInfo{Key: "cloudevent/blobs/x"},
		Header: &grpc.CloudEventHeader{Subject: authSubjA, Type: "dimo.attestation", Source: "did:web:relay.example", Id: "evt-1"},
	}}}

	got, err := NewServer(fixedEventService{events: []cloudevent.RawEvent{event("dimo.attestation", "did:web:relay.example")}}).ListCloudEventsFromIndex(ctxScoped(), req)
	require.NoError(t, err)
	assert.Len(t, got.GetCloudEvents(), 1)

	_, err = NewServer(fixedEventService{events: []cloudevent.RawEvent{event("dimo.status", "did:web:relay.example")}}).ListCloudEventsFromIndex(ctxScoped(), req)
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "the header claimed an attestation; the event is a status")

	_, err = NewServer(fixedEventService{events: []cloudevent.RawEvent{event("dimo.attestation", "did:web:other.example")}}).ListCloudEventsFromIndex(ctxScoped(), req)
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "an attestation, but from a source the grant does not cover")
}
