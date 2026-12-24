package admit

import (
	"context"
	"errors"
)

// Reasons Probe gives for din not being able to admit events.
const (
	// ReasonDauth: din could not get or sign its identity credential.
	ReasonDauth = "dauth"
	// ReasonOrgHostNotIssuer: the org host answered 401, or 403 with no code:
	// it doesn't know this node, or din's DID is not one of its issuers, and every
	// admission would 503.
	ReasonOrgHostNotIssuer = "orghost_not_issuer"
	// ReasonOrgHostBusy: the org host kept answering 429, so it is up but this
	// node asks more than its rate there allows.
	ReasonOrgHostBusy = "orghost_busy"
	// ReasonOrgHostDown: the org host gave no answer (network error, timeout,
	// 5xx).
	ReasonOrgHostDown = "orghost_down"
)

// probeVehicle is the vehicle Probe asks about. It is held by nobody, so a
// healthy host answers a refusal.
const probeVehicle = "did:dimo:probe"

// Probe checks, with one org host call, that din can admit events: its
// identity token and DPoP proof work and the org host accepts din as an
// issuer. It returns ok and an empty reason, or false and one of the
// Reason* values. Any answer about the vehicle (a grant, or a refusal such
// as not_covered) means the host works and din is an issuer. The call takes
// a turn from the global upstream pace but no relay's share, and it does not
// touch the grant cache.
func (a *Admitter) Probe(ctx context.Context) (ok bool, reason string) {
	if err := a.Upstream.takeGlobal(ctx); err != nil {
		return false, ReasonOrgHostDown
	}
	ctx, cancel := context.WithTimeout(ctx, grantReadTimeout)
	defer cancel()
	_, err := a.Authorizer.Authorize(ctx, a.ProbeCaller, probeVehicle, []string{"telemetry:write"})
	switch {
	case err == nil, errorsAsRefusal(err):
		return true, ""
	case errors.Is(err, ErrIdentity):
		return false, ReasonDauth
	case errors.Is(err, ErrNotIssuer):
		return false, ReasonOrgHostNotIssuer
	case errors.Is(err, ErrBusy):
		return false, ReasonOrgHostBusy
	default:
		return false, ReasonOrgHostDown
	}
}
