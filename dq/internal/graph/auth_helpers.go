package graph

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/internal/eventscope"
	"github.com/DIMO-Network/node-services/dq/internal/graph/model"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant"
	"github.com/DIMO-Network/node-services/dq/pkg/grpc"
	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	errNoTokenClaims     = "unauthorized: no token claims"
	errNoPermission      = "unauthorized: token does not hold raw:read for this subject, or documents:read for a filter naming only dimo.document.* types"
	errNoAccessToSubject = "unauthorized: token does not have access to this subject"
)

// documentTypePrefix is the type namespace of documents about a vehicle, such
// as dimo.document.thing.definition (a v2 car's details) or
// dimo.document.vehicle.registration: what documents:read reads.
const documentTypePrefix = "dimo.document."

// requireSubjectOptsByDID checks that the token may read the requested
// subject's cloud events and builds the search options, with the time bounds
// clamped to the ability's windows: an unbounded filter becomes bounded by
// the coverage, a bounded one is narrowed, and a filter that straddles a gap
// in coverage is refused so the caller splits it.
//
// raw:read reads every event. documents:read reads documents only, so it
// serves a filter whose types are all dimo.document.*: the controller of a
// car reading its details, or an app under a grant holding documents:read.
//
// Either ability may come with an event scope, the types, sources and IDs its
// grant is limited to. The filter is narrowed to the scope the same way it is
// clamped to the windows: a dimension the caller left open is pinned to what
// the grant covers, and a value outside it is refused (eventscope.Apply). For
// documents:read the documents-only test is made after that narrowing, so a
// grant scoped to document types serves a filter that names none.
func (r *queryResolver) requireSubjectOptsByDID(ctx context.Context, requestedDID string, filter *model.CloudEventFilter) (*grpc.AdvancedSearchOptions, error) {
	tok, _ := ctx.Value(ClaimsContextKey{}).(*tokenclaims.Token)
	if tok == nil {
		return nil, errorhandler.NewUnauthorizedError(ctx, errors.New(errNoTokenClaims))
	}
	// A tag grant names no subject: the org host says what it gives over this
	// one now, and the checks below run on that as on any grant.
	tok, err := taggrant.For(ctx, tok, requestedDID)
	if err != nil {
		return nil, taggrant.GraphQLError(ctx, err)
	}
	if !tok.Covers(requestedDID) {
		return nil, errorhandler.NewUnauthorizedError(ctx, errors.New(errNoAccessToSubject))
	}
	// The first ability that serves the read decides it. A refusal by an event
	// scope is kept in case neither does: it tells the caller more than "no
	// permission" would.
	var outOfScope error
	for _, ability := range []string{tokenclaims.AbilityRawRead, tokenclaims.AbilityDocumentsRead} {
		ws, scope, ok := tok.HoldsEvents(requestedDID, ability)
		if !ok {
			continue
		}
		opts := filterToAdvancedSearchOptions(filter, requestedDID)
		if err := eventscope.Apply(opts, scope); err != nil {
			if outOfScope == nil {
				outOfScope = err
			}
			continue
		}
		if ability == tokenclaims.AbilityDocumentsRead && !onlyDocuments(opts) {
			continue
		}
		if ws == nil {
			return opts, nil
		}
		after, before, err := clampSearch(ws, opts.After, opts.Before)
		if err != nil {
			return nil, errorhandler.NewUnauthorizedError(ctx, err)
		}
		opts.After, opts.Before = after, before
		return opts, nil
	}
	if outOfScope != nil {
		return nil, errorhandler.NewUnauthorizedError(ctx, fmt.Errorf("unauthorized: %w", outOfScope))
	}
	return nil, errorhandler.NewUnauthorizedError(ctx, errors.New(errNoPermission))
}

// onlyDocuments reports whether the search is limited to document types:
// at least one type, every one of them dimo.document.<something>.
func onlyDocuments(opts *grpc.AdvancedSearchOptions) bool {
	types := opts.GetType().GetIn()
	if len(types) == 0 {
		return false
	}
	for _, t := range types {
		if !strings.HasPrefix(t, documentTypePrefix) || len(t) == len(documentTypePrefix) {
			return false
		}
	}
	return true
}

// clampSearch narrows an optional [after, before) to the windows.
func clampSearch(ws tokenclaims.Windows, after, before *timestamppb.Timestamp) (*timestamppb.Timestamp, *timestamppb.Timestamp, error) {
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
		return nil, nil, fmt.Errorf("unauthorized: token covers nothing in the requested range")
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
		return nil, nil, fmt.Errorf("unauthorized: requested range straddles a gap in coverage; query the covered ranges separately")
	}
}
