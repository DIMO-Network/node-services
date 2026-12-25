package orghost

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
)

// ErrResolve marks a failure to read something an evaluation needed: the store
// or the directory did not answer. It is distinct from an evaluation that read
// everything and refused, which is the caller's problem and not the host's.
var ErrResolve = delegation.ErrResolver

// ControlSource answers control-state lookups. The DID directory is the one
// that counts (pkg/client.Client); tests supply their own.
type ControlSource interface {
	Control(ctx context.Context, did string) (*control.State, error)
}

// DefaultControlCacheTTL bounds how stale a cached control state may be. A
// transfer or revocation in the directory takes effect on the host within this
// long, which is well inside the token lifetimes spec §11.1 sets.
const DefaultControlCacheTTL = 30 * time.Second

// Resolver implements delegation.Resolver over this host's store and the DID
// directory (plan §3.3). Records are read from any repository on the host, so
// a chain from one org through another resolves as long as both live here;
// cross-host chains are the open question in plan §7.
type Resolver struct {
	Store   store.Store
	Control ControlSource
	// Now is the clock the cache ages by; nil means time.Now.
	Now func() time.Time
	// ControlCacheTTL is how long a fetched control state is served before the
	// directory is asked again; zero means DefaultControlCacheTTL.
	ControlCacheTTL time.Duration

	// most is maxGrants, but for tests.
	most int

	mu sync.Mutex
	// cache is what is remembered for everybody, and background what each asker's
	// background questions left (asBackground).
	cache, background map[controlKey]cachedControl
}

// controlKey is what a control state is remembered under. asker is empty but for
// background questions.
type controlKey struct{ asker, vehicle string }

type backgroundKey struct{}

// asBackground marks the request that set belongs to as asked because of something
// that a vehicle sent. How fast an answer comes tells whether the state was
// remembered, so such a question leaves nothing where anybody else's could find it: it
// would tell them, whatever they may read of the vehicle, that it just sent
// something, or met the condition of a webhook. asker is who may find it.
func asBackground(set func(key, value any), asker string) { set(backgroundKey{}, "background "+asker) }

// maxCachedControls bounds the control states a Resolver remembers, for everybody
// and for background questions each, so that those push out nobody else's. A caller
// names the vehicle, and one the directory does not hold is remembered too, so
// without a bound callers decide how much memory this takes.
const maxCachedControls = 10_000

type cachedControl struct {
	state   *control.State
	fetched time.Time
}

func (r *Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Resolver) controlTTL() time.Duration {
	if r.ControlCacheTTL > 0 {
		return r.ControlCacheTTL
	}
	return DefaultControlCacheTTL
}

func resolveErr(err error) error {
	if errors.Is(err, store.ErrTooMany) || store.IsBusy(err) {
		return fmt.Errorf("%w: %w", ErrResolve, err)
	}
	return fmt.Errorf("%w: %v", ErrResolve, err)
}

// stored converts a store record to what the evaluator reads. org is the
// repository it came from, which is what an empty committedBy or tombstone-by
// means: the org itself. The evaluator already reads an empty CommittedBy as
// the issuer; a tombstone's By is compared to the record's from directly, so
// the org's own tombstone has to name it.
func stored(org string, st *store.Stored) (*delegation.Stored, error) {
	rec, err := odrl.Decode(st.Record)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", st.URI, err)
	}
	out := &delegation.Stored{
		URI: st.URI, Record: *rec, CommittedAt: st.CommittedAt, CommittedBy: st.CommittedBy, ApprovedBy: st.ApprovedBy,
	}
	if st.Tombstone != nil {
		by := st.Tombstone.By
		if by == "" {
			by = org
		}
		out.Tombstone = &delegation.Tombstone{At: st.Tombstone.At, By: by}
	}
	return out, nil
}

// errNoRecord is store.ErrNotFound for who asked for that record, and for a grant that
// names it as its basis a refusal: such a grant is worth nothing. Were it an error, a
// question about everybody's holds couldn't be answered for one worthless claim.
var errNoRecord = fmt.Errorf("%w: %w", delegation.ErrInvalidRecord, store.ErrNotFound)

// Record implements delegation.Resolver. A URI nothing was ever committed
// under, or in a repository this host does not serve, is errNoRecord.
func (r *Resolver) Record(ctx context.Context, uri string) (*delegation.Stored, error) {
	org, collection, rkey, err := delegation.ParseURI(uri)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNoRecord, err)
	}
	if collection != delegation.CollectionDelegation && collection != delegation.CollectionRole {
		return nil, fmt.Errorf("%w: %s is not a delegation or role", errNoRecord, uri)
	}
	st, err := r.Store.Current(ctx, org, collection, rkey)
	if store.IsNotFound(err) {
		return nil, fmt.Errorf("%w: %s", errNoRecord, uri)
	}
	if err != nil {
		return nil, resolveErr(err)
	}
	return stored(org, st)
}

// Memberships implements delegation.Resolver: every version of each live
// membership record, CreatedBy the commit's witnessed author (plan §7).
func (r *Resolver) Memberships(ctx context.Context, tag, vehicle string) ([]delegation.Membership, error) {
	org, err := delegation.TagAuthority(tag)
	if err != nil {
		return nil, err
	}
	out, _, err := membershipVersions(ctx, r.Store, org, tag, vehicle)
	if store.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, resolveErr(err)
	}
	return out, nil
}

// TagSize implements delegation.Resolver.
func (r *Resolver) TagSize(ctx context.Context, tag string, at time.Time) (int, error) {
	org, err := delegation.TagAuthority(tag)
	if err != nil {
		return 0, err
	}
	n, err := r.Store.TagSize(ctx, org, tag, at)
	if store.IsNotFound(err) {
		return 0, nil
	}
	if err != nil {
		return 0, resolveErr(err)
	}
	return n, nil
}

// Custody implements delegation.Resolver. Periods are read from org's
// repository, oldest first.
func (r *Resolver) Custody(ctx context.Context, org, vehicle, holder string) ([]delegation.CustodyPeriod, error) {
	sts, err := r.Store.Custody(ctx, org, vehicle, holder)
	if err != nil {
		return nil, resolveErr(err)
	}
	return custodyOf(sts)
}

// custodyOf converts custody records to periods, oldest first.
func custodyOf(sts []store.Stored) ([]delegation.CustodyPeriod, error) {
	out := make([]delegation.CustodyPeriod, 0, len(sts))
	for i := range sts {
		var p delegation.CustodyPeriod
		if err := json.Unmarshal(sts[i].Record, &p); err != nil {
			return nil, fmt.Errorf("%s: %w", sts[i].URI, err)
		}
		out = append(out, p)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].From.Before(out[j].From) })
	return out, nil
}

// Roles implements delegation.Resolver: every version of every role org
// issued to member.
func (r *Resolver) Roles(ctx context.Context, org, member string) ([]delegation.Stored, error) {
	out, _, err := roleVersions(ctx, r.Store, org, member)
	if store.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, resolveErr(err)
	}
	return out, nil
}

// ControlState implements delegation.Resolver over the directory, cached for
// ControlCacheTTL. A DID the directory does not hold has no eras, which the
// evaluator turns into "not the controller of record".
func (r *Resolver) ControlState(ctx context.Context, vehicle string) (*control.State, error) {
	now := r.now()
	key := controlKey{vehicle: vehicle}
	key.asker, _ = ctx.Value(backgroundKey{}).(string)
	r.mu.Lock()
	if r.cache == nil {
		r.cache, r.background = map[controlKey]cachedControl{}, map[controlKey]cachedControl{}
	}
	cache := r.cache
	if key.asker != "" {
		cache = r.background
	}
	if c, ok := cache[key]; ok && now.Sub(c.fetched) < r.controlTTL() {
		r.mu.Unlock()
		return c.state, nil
	}
	r.mu.Unlock()

	state, err := r.Control.Control(ctx, vehicle)
	if errors.Is(err, client.ErrNotFound) {
		state = &control.State{DID: vehicle}
	} else if err != nil {
		return nil, resolveErr(fmt.Errorf("directory: %w", err))
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	// Answers don't arrive in the order they were asked for, and one that was not
	// asked for after the one that is here may be from before a sale.
	if c, ok := cache[key]; ok && !now.After(c.fetched) {
		return c.state, nil
	}
	if _, ok := cache[key]; !ok && len(cache) >= maxCachedControls {
		r.makeRoomLocked(cache, now)
	}
	cache[key] = cachedControl{state: state, fetched: now}
	return state, nil
}

// makeRoomLocked drops the expired control states, and when none are, a tenth
// of the rest: they are only asked for again.
func (r *Resolver) makeRoomLocked(cache map[controlKey]cachedControl, now time.Time) {
	for key, c := range cache {
		if now.Sub(c.fetched) >= r.controlTTL() {
			delete(cache, key)
		}
	}
	for key := range cache {
		if len(cache) <= maxCachedControls-maxCachedControls/10 {
			return
		}
		delete(cache, key)
	}
}

// Opening implements delegation.Resolver from any version of the
// controller's vehicleControl record for the vehicle.
func (r *Resolver) Opening(ctx context.Context, vehicle string, era uint64, controller string) (*control.Opening, error) {
	o, _, err := openingVersion(ctx, r.Store, vehicle, era, controller)
	if store.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, resolveErr(err)
	}
	return o, r.found(ctx, vehicle, o)
}

// found is an error when the lookup that under starts from misses the controller
// whose opening o was just read. Then nobody can say which records count: that
// controller's would be left out, and "no holds" would be an answer about
// somebody's car that is not known to be true.
func (r *Resolver) found(ctx context.Context, vehicle string, o *control.Opening) error {
	if o == nil {
		return nil
	}
	commitment, err := control.Commit(*o)
	if err != nil {
		return nil //nolint:nilerr // the evaluator finds that it proves nothing
	}
	orgs, err := r.Store.Controllers(ctx, vehicle, []string{commitment})
	if err == nil && orgs[commitment] != o.Controller {
		err = fmt.Errorf("the opening of %s by %s is not found by its commitment", vehicle, o.Controller)
	}
	if err != nil {
		return resolveErr(err)
	}
	return nil
}

// Party implements delegation.Resolver from the party table (plan §1 decision
// E). A DID the table does not name is an org if it has a repository here and
// otherwise unknown; neither is an attested operator.
func (r *Resolver) Party(ctx context.Context, did string) (delegation.Party, error) {
	p, err := r.Store.GetParty(ctx, did)
	if err == nil {
		return partyOf(p), nil
	}
	if !store.IsNotFound(err) {
		return delegation.Party{}, resolveErr(err)
	}
	if _, err := r.Store.GetOrg(ctx, did); err == nil {
		return delegation.Party{Kind: delegation.KindOrg}, nil
	} else if !store.IsNotFound(err) {
		return delegation.Party{}, resolveErr(err)
	}
	return delegation.Party{}, nil
}

func partyOf(p *store.Party) delegation.Party {
	out := delegation.Party{Operator: p.Operator}
	switch p.Kind {
	case store.KindPerson:
		out.Kind = delegation.KindPerson
	case store.KindOrg:
		out.Kind = delegation.KindOrg
	}
	return out
}

// Exclusives implements delegation.Resolver: the live exclusive claims over the
// vehicle whose validity contains at. Since is the validity start, or the commit
// time when the validity is open at the front, as the evaluator's tie rule
// expects.
func (r *Resolver) Exclusives(ctx context.Context, vehicle string, at time.Time) ([]delegation.ExclusiveHold, error) {
	return r.witness().Exclusives(ctx, vehicle, at)
}

// exclusives looks for claims under state, which has to be the one that
// everything else in the request goes by.
//
// A hold is of live abilities, so its chain starts from the controller of the era
// in force, and passes only through grants that let their holder hold exclusively
// or let others: a claim needs that of its basis. With asked, only claims that can
// matter for one of those abilities are sure to be there.
func (r *Resolver) exclusives(ctx context.Context, state *control.State, vehicle string, at time.Time, asked []string) ([]store.Stored, error) {
	live, _, err := r.controllers(ctx, state, vehicle, at)
	if err != nil {
		return nil, err
	}
	sts, err := r.under(ctx, search{vehicle: vehicle, at: at, asked: asked}, from(live...), 1)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(sts, func(st store.Stored) bool {
		rec, err := odrl.Decode(st.Record)
		return err != nil || len(rec.Exclusive) == 0
	}), nil
}

// controllers returns who controls vehicle now, and who did in another era of
// state, each proven by an opening here.
//
// None is an answer, not a failure: a controller may keep its records on another
// host, or never have opened its era, and the evaluator then refuses every chain
// that would start from it, holds too. Anything that could not be read, or
// doesn't fit together (found), is an error, and never fewer controllers.
func (r *Resolver) controllers(ctx context.Context, state *control.State, vehicle string, at time.Time) (live, former []string, err error) {
	var commitments []string
	for i := range state.Eras {
		commitments = append(commitments, state.Eras[i].Commitment)
	}
	if len(commitments) == 0 {
		return nil, nil, nil
	}
	orgs, err := r.Store.Controllers(ctx, vehicle, commitments)
	if err != nil {
		return nil, nil, resolveErr(err)
	}
	for i := range state.Eras {
		if era := &state.Eras[i]; orgs[era.Commitment] != "" && delegation.Span(era.Start, era.End).Contains(at) && !slices.Contains(live, orgs[era.Commitment]) {
			live = append(live, orgs[era.Commitment])
		}
	}
	for i := range state.Eras {
		if org := orgs[state.Eras[i].Commitment]; org != "" && !slices.Contains(live, org) && !slices.Contains(former, org) {
			former = append(former, org)
		}
	}
	return live, former, nil
}

// maxGrants is the most delegations that are looked at together. When there are
// more, whoever can write that many must not keep others from an answer that has
// nothing to do with them (apart, exclusives), and where they may matter the
// answer is an error.
const maxGrants = 1000

func (r *Resolver) limit() int { return cmp.Or(r.most, maxGrants) }

// A search is for the delegations in the chains over vehicle: those to member, or
// to an org it may act for, or, without a member, those that hold something
// exclusively or let others. With asked, only grants that carry one of those
// abilities are followed: nothing under another can have them.
type search struct {
	vehicle, member string
	at              time.Time
	asked           []string
}

// from is where the chains of roots start.
func from(roots ...string) []store.Link {
	var links []store.Link
	for _, org := range roots {
		links = append(links, store.Link{Org: org})
	}
	return links
}

// under returns what q looks for in the chains that go on from links, which are at
// depth. It follows what each was made under, not everything its holder ever wrote,
// and stops at what is revoked, over, or not to be passed on, since the evaluator
// refuses all that is under it. So nobody adds to a question but those whom the
// controller lets, now, and as far. When there are more than limit, the error is
// store.ErrTooMany.
func (r *Resolver) under(ctx context.Context, q search, links []store.Link, depth int) (found []store.Stored, err error) {
	seen := map[string]bool{}
	for room := r.limit(); len(links) > 0 && depth <= delegation.DefaultPolicy().MaxChainDepth; depth++ {
		sts, next, err := r.level(ctx, q, links, room)
		if err != nil {
			return nil, err
		}
		room, links = room-len(sts), next
		for _, st := range sts {
			if !seen[st.URI] {
				seen[st.URI] = true
				found = append(found, st)
			}
		}
	}
	return found, nil
}

// maxApart is the most lookups that apart makes. One takes some milliseconds, and
// whoever asks may have written the grants, to keep the store busy.
const maxApart = 50

// apart is for when there is too much under roots: it looks at each root, and then at
// each grant that it lets be passed on, by itself and with a share of its own of what
// the request may read, so that one of them who wrote too much takes no room from the
// others. The roots take turns, up to maxApart. judge gets the grants of each, and what
// it covers is the answer. That is never all there is, so it may grant and not refuse.
func (r *Resolver) apart(ctx context.Context, q search, roots []string, judge func([]store.Stored) (*delegation.Coverage, error)) (*delegation.Coverage, error) {
	each := func(parts int, read func() ([]store.Stored, error)) (*delegation.Coverage, error) {
		defer store.Share(ctx, parts)()
		sts, err := read()
		if errors.Is(err, store.ErrTooMany) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		return judge(sts)
	}
	left := maxApart
	var below [][]store.Link
	for i, root := range roots {
		if left == 0 {
			return nil, nil
		}
		left--
		// One part more, for what is below them.
		cov, err := each(len(roots)-i+1, func() (sts []store.Stored, err error) {
			var next []store.Link
			sts, next, err = r.level(ctx, q, from(root), r.limit())
			below = append(below, next)
			return sts, err
		})
		if cov != nil || err != nil {
			return cov, err
		}
	}
	var turns []store.Link
	for turn, more := 0, true; more; turn++ {
		more = false
		for _, next := range below {
			if turn < len(next) && len(turns) < left {
				turns, more = append(turns, next[turn]), true
			}
		}
	}
	for i, link := range turns {
		cov, err := each(len(turns)-i, func() ([]store.Stored, error) { return r.under(ctx, q, []store.Link{link}, 2) })
		if cov != nil || err != nil {
			return cov, err
		}
	}
	return nil, nil
}

// level is one step of under: the grants at links, at most room, and where the
// chains go on.
func (r *Resolver) level(ctx context.Context, q search, links []store.Link, room int) (sts []store.Stored, next []store.Link, err error) {
	sts, err = r.Store.GrantsUnder(ctx, store.GrantQuery{Vehicle: q.vehicle, At: q.at, Links: links, Member: q.member, Limit: room})
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrResolve, err)
	}
	for _, st := range sts {
		// A record that does not decode is one its writer could never act under.
		rec, err := odrl.Decode(st.Record)
		if err != nil || rec.Redelegate.Mode == "" || rec.Redelegate.Mode == delegation.RedelegateNone || !rec.Validity.Set().Contains(q.at) {
			continue
		}
		if q.member == "" && !rec.Redelegate.Exclusive && len(rec.Exclusive) == 0 {
			continue
		}
		if q.asked != nil && !slices.ContainsFunc(rec.Abilities, func(a string) bool { return slices.Contains(q.asked, a) }) {
			continue
		}
		next = append(next, store.Link{Org: rec.To, Basis: st.URI})
	}
	return sts, next, nil
}

// holdsOf converts the delegations the store found to the holds in force at
// time at.
func holdsOf(sts []store.Stored, at time.Time) ([]delegation.ExclusiveHold, error) {
	var holds []delegation.ExclusiveHold
	for i := range sts {
		// A claim that does not decode is one its writer could never act under,
		// and any org may have written it: it holds nothing, and must not fail
		// the question for everybody else who asks about the vehicle.
		rec, err := odrl.Decode(sts[i].Record)
		if err != nil {
			continue
		}
		if len(rec.Exclusive) == 0 || !rec.Validity.Set().Contains(at) {
			continue
		}
		since := sts[i].CommittedAt
		if rec.Validity.From != nil {
			since = *rec.Validity.From
		}
		holds = append(holds, delegation.ExclusiveHold{URI: sts[i].URI, Holder: rec.To, Abilities: rec.Exclusive, Since: since})
	}
	return holds, nil
}

var _ delegation.Resolver = (*Resolver)(nil)
