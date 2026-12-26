package rpc

import (
	"context"
	"time"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/internal/auth"
	"github.com/DIMO-Network/node-services/dq/internal/eventscope"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant"
	"github.com/DIMO-Network/node-services/dq/pkg/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// authorizeSubject enforces that the caller's token holds raw:read for
// requestedSubject and returns its windows (nil for none) and its event scope
// (nil for every event), both of which the read must stay inside. Fail-closed:
// a missing claim, an empty subject or a subject the token does not name all
// deny, since the fetch RPCs otherwise let any token read any subject's raw
// data.
//
// A tag grant holding raw:read counts through what the org host says it gives
// over the subject now (taggrant.For). When the host gives no answer the call
// fails Unavailable, which a client retries, and not PermissionDenied.
func (s *Server) authorizeSubject(ctx context.Context, requestedSubject string) (tokenclaims.Windows, *tokenclaims.EventScope, error) {
	claim, ok := auth.DQClaimFromContext(ctx)
	if !ok {
		return nil, nil, status.Error(codes.Unauthenticated, "no token claims")
	}
	if requestedSubject == "" {
		return nil, nil, status.Error(codes.PermissionDenied, "subject is required")
	}
	tok, err := taggrant.For(ctx, &claim.Token, requestedSubject)
	if err != nil {
		return nil, nil, taggrant.GRPCError()
	}
	ws, scope, ok := tok.HoldsEvents(requestedSubject, tokenclaims.AbilityRawRead)
	if !ok {
		return nil, nil, status.Error(codes.PermissionDenied, "no access to subject")
	}
	return ws, scope, nil
}

// applyScope narrows a read to the grant's event scope, as a gRPC status.
func applyScope(err error) error {
	if err == nil {
		return nil
	}
	return status.Error(codes.PermissionDenied, err.Error())
}

// authorizeAdvancedOpts authorizes every subject in opts, pins the subject
// filter to exactly that set so a caller-supplied NotIn cannot widen the read,
// narrows the type, source and id filters to the grant's event scope, and
// clamps the time bounds to the windows the token holds. Several subjects with
// different windows or event scopes are refused: one read, one coverage. An
// empty subject filter is rejected (no all-subjects read).
func (s *Server) authorizeAdvancedOpts(ctx context.Context, opts *grpc.AdvancedSearchOptions) error {
	if opts == nil {
		return status.Error(codes.PermissionDenied, "subject is required")
	}
	in := opts.GetSubject().GetIn()
	if len(in) == 0 {
		return status.Error(codes.PermissionDenied, "subject is required")
	}
	var windows tokenclaims.Windows
	var scope *tokenclaims.EventScope
	for i, subj := range in {
		ws, sc, err := s.authorizeSubject(ctx, subj)
		if err != nil {
			return err
		}
		if i == 0 {
			windows, scope = ws, sc
			continue
		}
		if !sameWindows(windows, ws) {
			return status.Error(codes.PermissionDenied, "subjects with different coverage windows must be fetched separately")
		}
		if !scope.Equal(sc) {
			return status.Error(codes.PermissionDenied, "subjects with different event scopes must be fetched separately")
		}
	}
	opts.Subject = &grpc.StringFilterOption{In: in}
	if err := applyScope(eventscope.Apply(opts, scope)); err != nil {
		return err
	}
	if windows == nil {
		return nil
	}
	after, before, err := clampBounds(windows, opts.After, opts.Before)
	if err != nil {
		return err
	}
	opts.After, opts.Before = after, before
	return nil
}

// authorizeOpts authorizes the single subject in a plain SearchOptions, pins
// it, and narrows the read to the grant's event scope and windows.
func (s *Server) authorizeOpts(ctx context.Context, opts *grpc.SearchOptions) error {
	if opts == nil {
		return status.Error(codes.PermissionDenied, "subject is required")
	}
	subject := opts.GetSubject().GetValue()
	ws, scope, err := s.authorizeSubject(ctx, subject)
	if err != nil {
		return err
	}
	opts.Subject = wrapperspb.String(subject)
	if err := applyScope(eventscope.ApplyBasic(opts, scope)); err != nil {
		return err
	}
	if ws == nil {
		return nil
	}
	after, before, err := clampBounds(ws, opts.After, opts.Before)
	if err != nil {
		return err
	}
	opts.After, opts.Before = after, before
	return nil
}

func sameWindows(a, b tokenclaims.Windows) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !sameTime(a[i].Start, b[i].Start) || !sameTime(a[i].End, b[i].End) {
			return false
		}
	}
	return true
}

func sameTime(a, b *time.Time) bool {
	switch {
	case a == nil && b == nil:
		return true
	case a == nil || b == nil:
		return false
	default:
		return a.Equal(*b)
	}
}

// clampBounds narrows an optional [after, before) to the windows.
func clampBounds(ws tokenclaims.Windows, after, before *timestamppb.Timestamp) (*timestamppb.Timestamp, *timestamppb.Timestamp, error) {
	var from, to *time.Time
	if after != nil {
		t := after.AsTime()
		from = &t
	}
	if before != nil {
		t := before.AsTime()
		to = &t
	}
	pieces := ws.ClampOpen(from, to)
	switch len(pieces) {
	case 0:
		return nil, nil, status.Error(codes.PermissionDenied, "token covers nothing in the requested range")
	case 1:
		var outAfter, outBefore *timestamppb.Timestamp
		if pieces[0].Start != nil {
			outAfter = timestamppb.New(*pieces[0].Start)
		}
		if pieces[0].End != nil {
			outBefore = timestamppb.New(*pieces[0].End)
		}
		return outAfter, outBefore, nil
	default:
		return nil, nil, status.Error(codes.PermissionDenied, "requested range straddles a gap in coverage; fetch the covered ranges separately")
	}
}
