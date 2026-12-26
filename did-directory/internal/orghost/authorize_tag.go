package orghost

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
)

// TagQuestion is the part of an AuthorizeRequest that asks about a tag
// (TagAuthorizeResponse). After and Limit ask for a page of the vehicles the
// delegation covers there: Limit 0 is none, and the host's page size is the
// most. A page that ends before the tag does says so with a cursor, so
// nothing is left out unsaid.
type TagQuestion struct {
	Tag   string `json:"tag,omitempty"`
	After string `json:"after,omitempty"`
	Limit int    `json:"limit,omitempty"`
}

var errPageWithoutTag = errors.New("after and limit page a tag's vehicles, and this request names no tag")

// TagAuthorizeResponse answers a POST /authorize that names a tag in place of
// a vehicle: whether the caller may exercise the delegation over that tag at
// all, and, when the request asks for a page of them, the vehicles it covers
// now, each with the coverage and era a request for that one vehicle would
// get.
//
// It is how an issuer mints one token for a whole tag, and how a data service
// holding such a token learns which vehicles are in the tag without the
// recipient listing them. The list is the one GET
// /orgs/:org/delegations/:rkey/vehicles gives the recipient, read here on the
// caller's behalf: a registered node's token reaches no other route.
type TagAuthorizeResponse struct {
	*delegation.TagStanding
	// Delegation is the record asked about.
	Delegation string    `json:"delegation"`
	At         time.Time `json:"at"`
	// Vehicles is one page, ordered by vehicle DID, of the vehicles the
	// delegation covers for the caller. Empty when no page was asked for.
	Vehicles []TagVehicle `json:"vehicles"`
	// Next is the cursor of the following page, absent on the last.
	Next string `json:"next,omitempty"`
	// Unread names a vehicle that could not be evaluated within what one
	// request may read. The page after Next goes on past it.
	Unread []string `json:"unread,omitempty"`
}

// TagVehicle is one vehicle of the tag: AuthorizeResponse without the time,
// which the page carries once.
type TagVehicle struct {
	*delegation.Coverage
	Era *uint64 `json:"era,omitempty"`
}

// authorizeTag answers the tag form of /authorize. The delegation's standing
// is checked first and refused as a vehicle request would be; then, for limit
// vehicles after the cursor, each of the tag's past and present members is
// evaluated exactly as a request naming it would be, and those the delegation
// does not cover for this caller are left out.
func (s *Server) authorizeTag(c *fiber.Ctx, ctx context.Context, log zerolog.Logger, req AuthorizeRequest, at time.Time) error {
	resp, err := s.answerTag(ctx, req, at)
	if err != nil {
		if callerNode(c) == "" && errors.Is(err, store.ErrBusy) {
			err = fmt.Errorf("%w: %v", ErrResolve, err)
		}
		if callerNode(c) != "" {
			log = log.With().Str("caller", logName(req.Caller)).Str("tag", logName(req.Tag)).Logger()
		}
		return s.refuse(c, log, req.URI, err)
	}
	log.Info().Str("uri", logName(req.URI)).Str("caller", logName(req.Caller)).Str("tag", logName(req.Tag)).
		Strs("abilities", logAbilities(req.Abilities)).Int("vehicles", len(resp.Vehicles)).Msg("authorized")
	return c.JSON(resp)
}

func (s *Server) answerTag(ctx context.Context, req AuthorizeRequest, at time.Time) (*TagAuthorizeResponse, error) {
	witness := s.resolver.witness()
	witness.asked = req.Abilities
	ev := &delegation.Evaluator{
		Resolver: witness,
		TooMuch:  func(err error) bool { return errors.Is(err, store.ErrTooMany) },
	}
	standing, err := ev.AuthorizeTag(ctx, req.URI, req.Caller, req.ClientID, req.Tag, req.Abilities, at)
	if err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("%w: %w for the time of one question, or a slow answer: %v", ErrResolve, store.ErrTooMany, err)
		}
		return nil, err
	}
	resp := &TagAuthorizeResponse{TagStanding: standing, Delegation: req.URI, At: at, Vehicles: []TagVehicle{}}
	limit := min(req.Limit, s.pageSize)
	if limit <= 0 {
		return resp, nil
	}

	rec, err := witness.Record(ctx, req.URI)
	if err != nil {
		return nil, err
	}
	candidates, err := s.candidates(ctx, &rec.Record, 1)
	if err != nil {
		return nil, resolveErr(err)
	}
	from := sort.Search(len(candidates), func(i int) bool { return candidates[i] > req.After })
	for i := from; i < len(candidates); i++ {
		vehicle := candidates[i]
		cov, err := ev.Authorize(ctx, req.URI, req.Caller, req.ClientID, vehicle, standing.Abilities, at)
		tooMany := errors.Is(err, store.ErrTooMany)
		switch {
		case tooMany && i > from:
			// Those before it may have left it too little: the next page begins with it.
			resp.Next = candidates[i-1]
		case tooMany:
			resp.Unread = []string{vehicle}
		case err == nil:
			resp.Vehicles = append(resp.Vehicles, TagVehicle{Coverage: cov, Era: eraAt(witness.states[vehicle], at)})
		case errors.Is(err, ErrResolve), store.IsBusy(err), ctx.Err() != nil:
			return nil, err
		}
		if tooMany || len(resp.Vehicles) == limit {
			if resp.Next == "" && i+1 < len(candidates) {
				resp.Next = vehicle
			}
			break
		}
	}
	return resp, nil
}

// validateTag checks the fields of the tag form: a delegation to ask about, a
// tag in place of the vehicle, and an optional page.
func (r *AuthorizeRequest) validateTag() error {
	switch {
	case len(r.Tag) > maxURILength:
		return fmt.Errorf("tag has %d bytes, at most %d are allowed", len(r.Tag), maxURILength)
	case len(r.After) > maxDIDLength:
		return fmt.Errorf("after has %d bytes, at most %d are allowed", len(r.After), maxDIDLength)
	case r.Vehicle != "":
		return errors.New("a request names a vehicle or a tag, not both")
	case r.AnyGrant || r.URI == "":
		return errors.New("a tag is asked about under one delegation: uri is required, and anyGrant is not accepted")
	case r.After != "" && (!vehicleDID.MatchString(r.After) || encodedSlash.MatchString(r.After)):
		return errors.New("after must be a vehicle DID")
	case r.Limit < 0:
		return errors.New("limit must not be negative")
	}
	if _, err := delegation.TagAuthority(r.Tag); err != nil {
		return fmt.Errorf("tag: %w", err)
	}
	return nil
}
