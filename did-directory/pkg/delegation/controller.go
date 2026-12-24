package delegation

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"
)

// ControlURI is the record a controller's opening for vehicle lives at in
// org's repository. It stands at the head of a controller's chain, since the
// opening is what proves the root (§10).
func ControlURI(org, vehicle string) string {
	return "at://" + org + "/" + CollectionVehicleControl + "/" + vehicle
}

// AuthorizeController checks that caller may use vehicle as its controller,
// with no delegation to name: "a root is implicit for the controller" (§7).
// The parties caller may act for are itself and the orgs in acting; in an org
// it acts through a live role covering the vehicle with every ability asked
// for, as a member exercising a grant to the org does (useRole). The first of
// them that gives all of abilities for at answers, or else the one that gives the most
// (More): a former controller with a role at the one now gets what the role gives.
//
// The controller reads every era it held, its opening proving each one, as a
// root with afterTransfer retainHistory would: a seller keeps the history of
// the years it owned the car and nothing after the sale. Live abilities are
// usable only in the current era, and a custody hold suspends them as it
// suspends any grant the holder's chain does not derive from (§12.2). Admin
// abilities are not data and are never in a coverage.
//
// A hard delete refuses every era it covers to its controller too
// (ErrDeleted). A party's refusal does not end the search: another party
// the caller acts for may have held an earlier era the delete does not
// reach, one before the latest era a protected sale opened. A buyer's delete
// reaches a seller's eras only through an erasable sale (or the seller's own
// revoke-since before it).
// When no party covers anything, an exclusive hold is the answer before ErrDeleted.
func (e *Evaluator) AuthorizeController(ctx context.Context, caller string, acting []string, vehicle string, abilities []string, at time.Time) (*Coverage, error) {
	parties := append([]string{caller}, acting...)
	asked := slices.DeleteFunc(slices.Clone(abilities), func(a string) bool { return ClassOf(a) == Admin })
	var best *Coverage
	var held, deleted error
	for i, org := range parties {
		if i > 0 && (org == caller || slices.Contains(parties[:i], org)) {
			continue
		}
		if org != caller {
			ok, err := e.useRole(ctx, org, caller, vehicle, abilities, at)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
		}
		cov, err := e.controllerCoverage(ctx, org, vehicle, abilities, at)
		switch {
		case err == nil:
			if len(cov.LacksAt(asked, at)) == 0 {
				return cov, nil
			}
			if cov.More(best, asked, at) {
				best = cov
			}
		case errors.Is(err, ErrNotCovered):
		case errors.Is(err, ErrExclusiveHold):
			held = cmp.Or(held, err)
		case errors.Is(err, ErrDeleted):
			deleted = cmp.Or(deleted, err)
		default:
			return nil, err
		}
	}
	if best != nil {
		return best, nil
	}
	return nil, cmp.Or(held, deleted, ErrNotCovered)
}

// controllerCoverage is what org holds over vehicle as its controller, limited
// to abilities: ErrNotCovered when org never controlled it, an
// ExclusiveHoldError when everything asked for is held by someone driving it.
func (e *Evaluator) controllerCoverage(ctx context.Context, org, vehicle string, abilities []string, at time.Time) (*Coverage, error) {
	var asked []string
	seen := make(map[string]bool, len(abilities))
	for _, a := range abilities {
		if ClassOf(a) != Admin && !seen[a] {
			seen[a] = true
			asked = append(asked, a)
		}
	}
	// The implicit root, as the record it would be if it were written down. It
	// was committed now: a controller inside one of its own revocation windows
	// (§8) cannot act as one until the window closes.
	root := &Stored{
		URI: ControlURI(org, vehicle),
		Record: Record{
			Type: TypeDelegation, From: org, To: org, Covers: Covers{Vehicle: vehicle},
			Abilities: asked, AfterTransfer: RetainHistory,
		},
		CommittedAt: at,
	}
	hist, live, err := e.root(ctx, root, vehicle, at)
	if err != nil {
		return nil, err
	}
	cov := &Coverage{Vehicle: vehicle, Historical: map[string]Set{}, Chain: []string{root.URI}}
	for _, a := range asked {
		switch {
		case ClassOf(a) == Historical:
			if !hist[a].IsEmpty() {
				cov.Historical[a] = hist[a]
			}
		case live[a]:
			cov.Live = append(cov.Live, a)
		}
	}
	if cov.Empty() {
		return nil, ErrNotCovered
	}
	if len(cov.Live) == 0 {
		return cov, nil
	}
	if err := e.applyExclusives(ctx, root, vehicle, at, cov); err != nil {
		return nil, err
	}
	if cov.Empty() {
		return nil, &ExclusiveHoldError{Suspended: cov.Suspended}
	}
	return cov, nil
}
