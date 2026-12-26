package graph

import (
	"context"
	"errors"
	"fmt"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/dq/internal/graph/model"
	"github.com/DIMO-Network/node-services/dq/internal/taggrant"
	"github.com/DIMO-Network/server-garage/pkg/gql/errorhandler"
)

// Page size of tagVehicles. The org host caps a page at its own size as well.
const (
	defaultTagVehiclesLimit = 100
	maxTagVehiclesLimit     = 1000
)

// listTagVehicles is the tagVehicles query: one page of the vehicles the
// token's tag grant for tag covers now, as the org host lists them for the
// token's subject.
//
// The field carries no directive, since it names no subject to check: the
// token must hold a tag grant for exactly this tag, and the org host decides
// the rest. Its refusal (a revoked delegation, a caller who is no longer a
// member of the recipient) is unauthorized; no answer from it is
// SERVICE_UNAVAILABLE, which the caller retries.
func listTagVehicles(ctx context.Context, tag string, delegation, after *string, limit *int) (*model.TagVehiclesPage, error) {
	tok, _ := ctx.Value(ClaimsContextKey{}).(*tokenclaims.Token)
	if tok == nil {
		return nil, errorhandler.NewUnauthorizedError(ctx, errors.New(errNoTokenClaims))
	}
	n := defaultTagVehiclesLimit
	if limit != nil {
		n = *limit
	}
	if n < 1 || n > maxTagVehiclesLimit {
		return nil, errorhandler.NewBadRequestError(ctx, fmt.Errorf("limit must be from 1 to %d, got %d", maxTagVehiclesLimit, n))
	}
	page, err := taggrant.Vehicles(ctx, tok, tag, deref(delegation), deref(after), n)
	if err != nil {
		return nil, tagVehiclesError(ctx, err)
	}
	out := &model.TagVehiclesPage{
		Tag:        page.Tag,
		Delegation: page.Delegation,
		Vehicles:   make([]*model.TagVehicle, 0, len(page.Vehicles)),
		Unread:     append([]string{}, page.Unread...),
	}
	if page.Next != "" {
		out.Next = &page.Next
	}
	for _, v := range page.Vehicles {
		tv := &model.TagVehicle{Subject: v.Subject, Abilities: make([]*model.TagVehicleAbility, 0, len(v.Abilities))}
		for _, a := range v.Abilities {
			ws := make([]*model.TagWindow, 0, len(a.Windows))
			for _, w := range a.Windows {
				ws = append(ws, &model.TagWindow{From: w.Start, To: w.End})
			}
			tv.Abilities = append(tv.Abilities, &model.TagVehicleAbility{Ability: a.Ability, Windows: ws})
		}
		if v.Events != nil {
			tv.EventScope = &model.TagEventScope{
				Types:   append([]string{}, v.Events.Types...),
				Sources: append([]string{}, v.Events.Sources...),
				Ids:     append([]string{}, v.Events.IDs...),
			}
		}
		out.Vehicles = append(out.Vehicles, tv)
	}
	return out, nil
}

// tagVehiclesError is the field error for a listing that failed.
func tagVehiclesError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, taggrant.ErrNoTagGrant), errors.Is(err, taggrant.ErrDisabled):
		return errorhandler.NewUnauthorizedError(ctx, fmt.Errorf("unauthorized: %w", err))
	case errors.Is(err, taggrant.ErrAmbiguous):
		return errorhandler.NewBadRequestError(ctx, err)
	}
	if refusal, ok := errors.AsType[*taggrant.Refusal](err); ok {
		// A 400 is the host unable to read the tag or the cursor, which are the
		// caller's arguments.
		if refusal.Status == 400 {
			return errorhandler.NewBadRequestError(ctx, errors.New(refusal.Message))
		}
		return errorhandler.NewUnauthorizedError(ctx, fmt.Errorf("unauthorized: the tag grant was refused: %s (%s)", refusal.Message, refusal.Code))
	}
	return taggrant.GraphQLError(ctx, err)
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
