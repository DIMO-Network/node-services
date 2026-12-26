// Package taggrant makes dq honour tag grants: grants in an access token that
// name a tag and a delegation in place of one vehicle (tokenclaims.Grant.Tag).
//
// Such a grant says that the token's subject may exercise the delegation over
// whichever vehicles are in the tag when the token is used. So nothing in the
// token says whether a vehicle is covered, or over which windows: dq asks the
// org host each time a vehicle is read, and turns the answer into the grants a
// token for that one vehicle would carry. Every check written for those grants
// (the directives, the cloud event reads, the fetch RPCs) then runs unchanged
// on the result.
//
// An answer is reused for a short time (GrantTTL, RefusalTTL). That time is how
// late a vehicle leaving the tag, a leave date or a revoked delegation takes
// effect, so it is kept short. When the host gives no answer, the request is
// refused as retryable: an answer past its time is never served.
package taggrant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/rs/zerolog"
	"golang.org/x/sync/singleflight"
)

const (
	// DefaultGrantTTL is how long the host's coverage of a vehicle is reused.
	DefaultGrantTTL = 10 * time.Second
	// DefaultRefusalTTL is how long the host's refusal of a vehicle is reused.
	DefaultRefusalTTL = 10 * time.Second
)

// askTimeout bounds one question to the host. The question is shared by every
// check waiting on it, so it does not stop when one of them gives up; without
// a bound of its own a hung host would hold all of them.
const askTimeout = 5 * time.Second

// minSweep is the size below which the cache is not swept.
const minSweep = 1024

var (
	// ErrNoTagGrant is that the token holds no tag grant for the tag asked
	// about.
	ErrNoTagGrant = errors.New("token holds no tag grant for this tag")
	// ErrAmbiguous is that the token holds tag grants for the tag under several
	// delegations, and the question names none of them.
	ErrAmbiguous = errors.New("token holds this tag under several delegations")
)

// Config is how long a Resolver reuses the host's answers.
type Config struct {
	// GrantTTL is how long a coverage is reused; DefaultGrantTTL when zero.
	GrantTTL time.Duration
	// RefusalTTL is how long a refusal is reused; DefaultRefusalTTL when zero.
	RefusalTTL time.Duration
}

// Resolver resolves tag grants against the org host. It is safe for concurrent
// use.
type Resolver struct {
	asker      Asker
	grantTTL   time.Duration
	refusalTTL time.Duration
	log        *zerolog.Logger
	now        func() time.Time
	verify     Verifier

	asks singleflight.Group

	mu        sync.Mutex
	cache     map[string]answer
	nextSweep int
}

// answer is what the host said about one question: a coverage or a refusal,
// good until expires.
type answer struct {
	cov     *Coverage
	refusal *Refusal
	expires time.Time
}

// NewResolver returns a resolver asking a.
func NewResolver(a Asker, cfg Config, log *zerolog.Logger) *Resolver {
	if log == nil {
		nop := zerolog.Nop()
		log = &nop
	}
	if cfg.GrantTTL <= 0 {
		cfg.GrantTTL = DefaultGrantTTL
	}
	if cfg.RefusalTTL <= 0 {
		cfg.RefusalTTL = DefaultRefusalTTL
	}
	return &Resolver{
		asker:      a,
		grantTTL:   cfg.GrantTTL,
		refusalTTL: cfg.RefusalTTL,
		log:        log,
		now:        time.Now,
		cache:      map[string]answer{},
	}
}

// ErrStale is what a Verifier returns when the grants it was shown no longer
// stand: the tag grant then gives nothing over that vehicle.
var ErrStale = errors.New("grants built from a tag grant are stale")

// Verifier checks the grants built for one vehicle as dq checks a token's own
// grants when it arrives (the control era): it returns the token to use, which
// may hold less, ErrStale when the grants do not stand, or another error when
// it cannot tell.
type Verifier func(ctx context.Context, tok *tokenclaims.Token) (*tokenclaims.Token, error)

// SetVerifier makes the resolver pass what it builds through v. Call it before
// the resolver is shared.
func (r *Resolver) SetVerifier(v Verifier) { r.verify = v }

// SetClock replaces the clock the resolver reads, for tests. Call it before
// the resolver is shared.
func (r *Resolver) SetClock(now func() time.Time) { r.now = now }

// Resolve returns the token to judge a read of subject by. A token that names
// the subject itself, or holds no tag grant, is returned as it is. Otherwise
// the host is asked about the subject under each tag grant, and the result is
// a copy of tok whose grants are its grants for single vehicles plus, for the
// subject, what the host's answers give. When no tag grant gives anything, tok
// is returned as it is, and the checks refuse it as a token that does not
// cover the subject.
//
// An error wraps ErrUnavailable: the host gave no answer and none in its time
// is remembered. Resolve never modifies tok.
func (r *Resolver) Resolve(ctx context.Context, tok *tokenclaims.Token, subject string) (*tokenclaims.Token, error) {
	if tok == nil || tok.Covers(subject) {
		return tok, nil
	}
	tags := tok.TagGrants()
	// The host takes only a DID for a vehicle. Anything else is in no tag, and
	// not worth a question.
	if len(tags) == 0 || !isDID(subject) {
		return tok, nil
	}
	var built []tokenclaims.Grant
	for _, tg := range tags {
		cov, err := r.coverage(ctx, tok.Subject, tg, subject)
		if err != nil {
			// One grant's answer missing leaves what the token reads unknown:
			// served without it, a read it covers would be refused as not
			// covered, which the caller would not retry.
			return nil, err
		}
		if cov == nil {
			continue
		}
		grants, err := grantsFor(cov, tg, subject)
		if err == nil {
			err = conflict(built, grants)
		}
		if err != nil {
			r.log.Warn().Err(err).Str("delegation", tg.Delegation).Str("subject", subject).
				Msg("org host's answer for a tag grant ignored")
			continue
		}
		built = append(built, grants...)
	}
	if len(built) == 0 {
		return tok, nil
	}
	if r.verify != nil {
		// The token's own grants passed this check when the request arrived;
		// these did not exist then.
		only := *tok
		only.Grants = built
		verified, err := r.verify(ctx, &only)
		switch {
		case errors.Is(err, ErrStale):
			r.log.Debug().Err(err).Str("subject", subject).Msg("tag grant gives nothing: the vehicle's control moved")
			return tok, nil
		case err != nil:
			return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		built = verified.Grants
		if len(built) == 0 {
			return tok, nil
		}
	}
	out := *tok
	out.Grants = make([]tokenclaims.Grant, 0, len(tok.Grants)+len(built))
	for _, g := range tok.Grants {
		if !g.IsTag() {
			out.Grants = append(out.Grants, g)
		}
	}
	out.Grants = append(out.Grants, built...)
	return &out, nil
}

// coverage is the host's answer about subject under one tag grant, from the
// cache or the host. A refusal is a nil coverage.
func (r *Resolver) coverage(ctx context.Context, caller string, tg tokenclaims.Grant, subject string) (*Coverage, error) {
	abilities := slices.Clone(tg.Abilities)
	sort.Strings(abilities)
	abilities = slices.Compact(abilities)
	key := strings.Join(append([]string{caller, tg.Delegation, tg.Client, subject}, abilities...), "\x00")

	if a, ok := r.cached(key); ok {
		asksTotal.WithLabelValues(outcomeHit).Inc()
		return a.cov, nil
	}
	// One question for every check that wants this answer now: the fields of a
	// GraphQL query run at once, and each asks about the same subject.
	ch := r.asks.DoChan(key, func() (any, error) {
		// Another check may have stored the answer between this one's look and
		// its turn here.
		if a, ok := r.cached(key); ok {
			return a, nil
		}
		askCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), askTimeout)
		defer cancel()
		// The answer's time runs from when it was asked for: by the time a slow
		// host answers, part of it has passed.
		asked := r.now()
		cov, err := r.asker.Vehicle(askCtx, VehicleRequest{
			Delegation: tg.Delegation, Caller: caller, Client: tg.Client, Vehicle: subject, Abilities: abilities,
		})
		var a answer
		if refusal, ok := errors.AsType[*Refusal](err); ok {
			asksTotal.WithLabelValues(outcomeRefused).Inc()
			r.log.Debug().Str("code", refusal.Code).Str("delegation", tg.Delegation).Str("subject", subject).
				Msg("org host refused a tag grant for a vehicle")
			a = answer{refusal: refusal, expires: asked.Add(r.refusalTTL)}
		} else if err != nil {
			asksTotal.WithLabelValues(outcomeUnavailable).Inc()
			r.log.Warn().Err(err).Str("delegation", tg.Delegation).Msg("org host gave no answer about a tag grant")
			if !errors.Is(err, ErrUnavailable) {
				err = fmt.Errorf("%w: %w", ErrUnavailable, err)
			}
			return nil, err
		} else {
			asksTotal.WithLabelValues(outcomeMiss).Inc()
			a = answer{cov: cov, expires: asked.Add(r.grantTTL)}
		}
		r.store(key, a)
		return a, nil
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(answer).cov, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, ctx.Err())
	}
}

// cached returns the answer stored under key, if its time has not passed.
func (r *Resolver) cached(key string) (answer, bool) {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.cache[key]
	if !ok || !now.Before(a.expires) {
		return answer{}, false
	}
	return a, true
}

// store keeps a under key, and drops the answers whose time has passed once
// the cache has doubled since the last sweep (minimum minSweep), as
// era.Checker does: questions no longer asked do not grow the cache without
// bound, and the cost per insert stays constant.
func (r *Resolver) store(key string, a answer) {
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cache[key] = a
	if len(r.cache) < r.nextSweep {
		return
	}
	for k, v := range r.cache {
		if !now.Before(v.expires) {
			delete(r.cache, k)
		}
	}
	r.nextSweep = max(2*len(r.cache), minSweep)
}

// grantsFor turns the host's coverage of subject under the tag grant tg into
// the grants a token for that one vehicle would carry, as dauth's exchange
// does: one per distinct window set, so the token stays a flat list of what
// may be read when, each with the chain, era and event scope of the answer.
//
// Only abilities tg itself lists are taken: the host is asked for those, and
// is not believed for more. Live abilities are dropped, since a tag grant
// carries none. An answer about another vehicle, with windows that are not
// well formed, or with an event scope beside an ability no scope narrows, is
// an error: a grant built from it would read past what was granted.
func grantsFor(cov *Coverage, tg tokenclaims.Grant, subject string) ([]tokenclaims.Grant, error) {
	if cov.Vehicle != subject {
		return nil, fmt.Errorf("answer is about %q, not the vehicle asked about", cov.Vehicle)
	}
	byWindows := map[string][]string{}
	for ability, ws := range cov.Historical {
		if len(ws) == 0 || !slices.Contains(tg.Abilities, ability) || !tokenclaims.IsHistorical(ability) {
			continue
		}
		if err := ws.Validate(); err != nil {
			return nil, fmt.Errorf("windows of %s: %w", ability, err)
		}
		if cov.Events != nil && !tokenclaims.ReadsCloudEvents(ability) {
			return nil, fmt.Errorf("event scope beside %s, which it cannot narrow", ability)
		}
		key, err := json.Marshal(ws)
		if err != nil {
			return nil, fmt.Errorf("windows of %s: %w", ability, err)
		}
		byWindows[string(key)] = append(byWindows[string(key)], ability)
	}
	if cov.Events != nil {
		if err := cov.Events.Validate(); err != nil {
			return nil, fmt.Errorf("event scope: %w", err)
		}
	}
	grants := make([]tokenclaims.Grant, 0, len(byWindows))
	for _, abilities := range byWindows {
		sort.Strings(abilities)
		grants = append(grants, tokenclaims.Grant{
			Subject: subject, Abilities: abilities, Windows: cov.Historical[abilities[0]],
			Chain: cov.Chain, Era: cov.Era, Events: cov.Events,
		})
	}
	// By first ability, so the same answer always builds the same grants.
	sort.Slice(grants, func(i, j int) bool { return grants[i].Abilities[0] < grants[j].Abilities[0] })
	return grants, nil
}

// conflict refuses grants that give an ability under another event scope than
// built already does. Two tag grants can cover one vehicle; a token holding
// one ability under two scopes is one tokenclaims.Token.Validate refuses, and
// HoldsEvents answers that such a token holds nothing.
func conflict(built, grants []tokenclaims.Grant) error {
	for _, g := range grants {
		for _, prev := range built {
			if prev.Events.Equal(g.Events) {
				continue
			}
			for _, a := range g.Abilities {
				if slices.Contains(prev.Abilities, a) {
					return fmt.Errorf("%s under another event scope than an earlier tag grant gives", a)
				}
			}
		}
	}
	return nil
}

func isDID(s string) bool {
	return strings.HasPrefix(s, "did:") && len(s) > len("did:") && !strings.ContainsAny(s, " \t\r\n")
}

// Page is one page of the vehicles a tag grant covers now.
type Page struct {
	Tag        string
	Delegation string
	Vehicles   []Vehicle
	// Next is the cursor of the following page, empty on the last.
	Next string
	// Unread names vehicles the host could not evaluate in one request.
	Unread []string
}

// Vehicle is one vehicle of a tag, and what the tag grant reads of it.
type Vehicle struct {
	Subject   string
	Abilities []AbilityWindows
	// Events is the event scope the abilities read inside; nil is every event.
	Events *tokenclaims.EventScope
}

// AbilityWindows is the data-timestamp windows one ability may read.
type AbilityWindows struct {
	Ability string
	Windows tokenclaims.Windows
}

// Vehicles lists the vehicles the token's tag grant for tag covers now, one
// page after the cursor, each with the windows a read of it would be held to.
// delegation picks among several tag grants for the same tag, and may be empty
// when the token holds one. The list is not cached.
//
// Its errors are ErrNoTagGrant, ErrAmbiguous, a *Refusal, or wrap
// ErrUnavailable.
func (r *Resolver) Vehicles(ctx context.Context, tok *tokenclaims.Token, tag, delegation, after string, limit int) (*Page, error) {
	tg, err := tagGrant(tok, tag, delegation)
	if err != nil {
		return nil, err
	}
	askCtx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	answer, err := r.asker.Tag(askCtx, TagRequest{
		Delegation: tg.Delegation, Caller: tok.Subject, Client: tg.Client, Tag: tg.Tag, Abilities: tg.Abilities,
		After: after, Limit: limit,
	})
	if err != nil {
		if _, refused := errors.AsType[*Refusal](err); refused {
			listsTotal.WithLabelValues(outcomeRefused).Inc()
			return nil, err
		}
		listsTotal.WithLabelValues(outcomeUnavailable).Inc()
		r.log.Warn().Err(err).Str("delegation", tg.Delegation).Msg("org host gave no answer about a tag")
		if !errors.Is(err, ErrUnavailable) {
			err = fmt.Errorf("%w: %w", ErrUnavailable, err)
		}
		return nil, err
	}
	listsTotal.WithLabelValues(outcomeMiss).Inc()
	page := &Page{Tag: tg.Tag, Delegation: tg.Delegation, Vehicles: []Vehicle{}, Next: answer.Next, Unread: answer.Unread}
	for i := range answer.Vehicles {
		cov := &answer.Vehicles[i]
		grants, err := grantsFor(cov, *tg, cov.Vehicle)
		if err != nil {
			r.log.Warn().Err(err).Str("delegation", tg.Delegation).Str("subject", cov.Vehicle).
				Msg("org host's answer for a vehicle of a tag ignored")
			continue
		}
		if len(grants) == 0 {
			continue
		}
		v := Vehicle{Subject: cov.Vehicle, Events: cov.Events}
		for _, g := range grants {
			for _, a := range g.Abilities {
				v.Abilities = append(v.Abilities, AbilityWindows{Ability: a, Windows: g.Windows})
			}
		}
		sort.Slice(v.Abilities, func(i, j int) bool { return v.Abilities[i].Ability < v.Abilities[j].Ability })
		page.Vehicles = append(page.Vehicles, v)
	}
	return page, nil
}

// tagGrant picks the token's tag grant for tag, under delegation when it is
// named.
func tagGrant(tok *tokenclaims.Token, tag, delegation string) (*tokenclaims.Grant, error) {
	if tok == nil {
		return nil, ErrNoTagGrant
	}
	var found []tokenclaims.Grant
	for _, g := range tok.TagGrants() {
		if g.Tag == tag && (delegation == "" || g.Delegation == delegation) {
			found = append(found, g)
		}
	}
	switch len(found) {
	case 0:
		return nil, ErrNoTagGrant
	case 1:
		return &found[0], nil
	}
	uris := make([]string, len(found))
	for i, g := range found {
		uris[i] = g.Delegation
	}
	return nil, fmt.Errorf("%w: name one of %s", ErrAmbiguous, strings.Join(uris, ", "))
}
