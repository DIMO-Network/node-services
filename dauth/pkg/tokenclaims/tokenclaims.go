// Package tokenclaims is the claim set of the access tokens dauth's /exchange
// mints and dq checks (design spec §11.1). A token names the caller (sub),
// the DPoP key it is bound to (cnf.jkt) and one or more grants: what the
// caller may read or do about which vehicle, and for historical abilities,
// over which data-timestamp windows.
package tokenclaims

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// Token is the claim set of an access token.
type Token struct {
	jwt.RegisteredClaims
	// Confirmation binds the token to the DPoP key whose thumbprint it names
	// (RFC 9449 §6.1). Every token dauth mints carries one.
	Confirmation *Confirmation `json:"cnf,omitempty"`
	// Grants is what the token allows, one entry per (subject, window set).
	Grants []Grant `json:"grants"`
}

// Confirmation is the cnf claim.
type Confirmation struct {
	// JKT is the RFC 7638 thumbprint of the DPoP public key.
	JKT string `json:"jkt"`
}

// Grant is one subject's abilities under one set of windows. A single
// evaluation of a delegation can yield several grants for the same subject
// when its abilities have different windows: the issuer groups abilities by
// window so the token stays flat.
type Grant struct {
	// Subject is the vehicle DID.
	Subject string `json:"subject"`
	// Abilities are the ability names (telemetry:read, location:precise, ...).
	Abilities []string `json:"abilities"`
	// Windows are the data-timestamp intervals the abilities may read, for
	// historical abilities. Absent for live abilities, which are usable at the
	// time of the request for as long as the token lasts.
	Windows Windows `json:"windows,omitempty"`
	// Chain is the delegation chain the grant was evaluated from, record URIs
	// from the exercised delegation to its root.
	Chain []string `json:"chain,omitempty"`
	// Era is the vehicle's control era the org host evaluated this grant in;
	// dq refuses the token once the vehicle's era has moved. A pointer so era
	// 0 (genesis) stays distinct from no era.
	Era *uint64 `json:"era,omitempty"`
	// Events narrows the cloud events the abilities read to some types,
	// sources or IDs; nil is every event. Only a grant whose abilities all read
	// cloud events (ReadsCloudEvents) carries one.
	Events *EventScope `json:"events,omitempty"`
}

// Validate implements the structural checks a validator applies before
// trusting the grants: a subject, an expiry, a DPoP binding (spec §11.1:
// tokens are always DPoP-bound), at least one grant, and every grant with a
// DID subject, at least one ability and well-formed windows, which a grant of
// historical abilities must carry: a missing window would read as no
// restriction at all. An event scope must be well formed, sit only beside
// abilities it can narrow, and be the same on every grant of one subject and
// ability, so that what the token reads is never a guess between two scopes.
func (t *Token) Validate() error {
	if t.Subject == "" {
		return errors.New("sub is required")
	}
	if t.ExpiresAt == nil {
		return errors.New("exp is required")
	}
	if t.Confirmation == nil || t.Confirmation.JKT == "" {
		return errors.New("cnf.jkt is required: every token is bound to a DPoP key")
	}
	if len(t.Grants) == 0 {
		return errors.New("grants must not be empty")
	}
	for i, g := range t.Grants {
		if !strings.HasPrefix(g.Subject, "did:") || len(g.Subject) == len("did:") {
			return fmt.Errorf("grants[%d]: subject must be a DID", i)
		}
		if len(g.Abilities) == 0 {
			return fmt.Errorf("grants[%d]: abilities must not be empty", i)
		}
		if slices.Contains(g.Abilities, "") {
			return fmt.Errorf("grants[%d]: abilities must not contain an empty string", i)
		}
		if err := g.Windows.Validate(); err != nil {
			return fmt.Errorf("grants[%d]: windows: %w", i, err)
		}
		if g.Windows == nil && slices.ContainsFunc(g.Abilities, IsHistorical) {
			return fmt.Errorf("grants[%d]: historical abilities need windows", i)
		}
		if g.Events != nil {
			if err := g.Events.Validate(); err != nil {
				return fmt.Errorf("grants[%d]: events: %w", i, err)
			}
			for _, a := range g.Abilities {
				if !ReadsCloudEvents(a) {
					return fmt.Errorf("grants[%d]: an event scope cannot narrow %s", i, a)
				}
			}
		}
		for j, prev := range t.Grants[:i] {
			if prev.Subject != g.Subject || prev.Events.Equal(g.Events) {
				continue
			}
			for _, a := range g.Abilities {
				if slices.Contains(prev.Abilities, a) {
					return fmt.Errorf("grants[%d] and grants[%d]: %s for one subject under two event scopes", j, i, a)
				}
			}
		}
	}
	return nil
}

// Holds reports whether the token grants ability over subject in full, and
// over which windows. A nil Windows with ok true means no data-timestamp
// restriction: the ability is live, or was granted without one. When several
// grants name the subject and ability, their windows are unioned.
//
// A grant with an event scope does not count: it reads some cloud events, not
// the ability in full, and a caller that asks here has no way to hear which.
// So a check written before scopes existed, or one that has nothing to do with
// cloud events, refuses a scoped grant instead of reading past its scope. The
// cloud event reads ask HoldsEvents.
func (t *Token) Holds(subject, ability string) (Windows, bool) {
	ws, scope, ok := t.HoldsEvents(subject, ability)
	if scope != nil {
		return nil, false
	}
	return ws, ok
}

// HoldsEvents is Holds for a read of cloud events: it also counts grants with
// an event scope, and returns the scope the read must stay inside, nil for
// every event.
//
// Every grant of the subject and ability must carry the same scope, which
// Validate checks. Given a token where they differ, it answers that nothing is
// held: picking one of two scopes would be a guess.
func (t *Token) HoldsEvents(subject, ability string) (Windows, *EventScope, bool) {
	var out Windows
	var scope *EventScope
	found, unwindowed := false, false
	for _, g := range t.Grants {
		if g.Subject != subject || !slices.Contains(g.Abilities, ability) {
			continue
		}
		if found && !scope.Equal(g.Events) {
			return nil, nil, false
		}
		found, scope = true, g.Events
		if g.Windows == nil {
			unwindowed = true
		}
		out = append(out, g.Windows...)
	}
	switch {
	case !found:
		return nil, nil, false
	case unwindowed:
		return nil, scope, true
	}
	return out.normalize(), scope, true
}

// Covers reports whether any grant names subject.
func (t *Token) Covers(subject string) bool {
	return slices.ContainsFunc(t.Grants, func(g Grant) bool { return g.Subject == subject })
}

// Subjects lists the distinct subjects the token names, in first-seen order.
func (t *Token) Subjects() []string {
	var out []string
	for _, g := range t.Grants {
		if !slices.Contains(out, g.Subject) {
			out = append(out, g.Subject)
		}
	}
	return out
}
