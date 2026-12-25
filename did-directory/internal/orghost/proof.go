package orghost

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/proof"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/gofiber/fiber/v2"
)

// recorder is the host's resolver with a transcript: every record, party,
// count and era log an evaluation reads is kept, so that once the evaluation
// is done the transcript can be bundled as a coverage proof (spec §11.3) and
// replayed offline by pkg/proof over exactly what the host consulted.
//
// The record-backed methods go to the store themselves rather than through
// the embedded Resolver, because the proof needs the commits behind each
// record and the evaluator's view has already shed them. The conversions are
// the Resolver's own, so what the transcript holds is what the evaluation saw.
type recorder struct {
	*Resolver
	at time.Time

	records  map[string]store.Stored   // by URI, current state
	commits  map[string]repo.Committed // by org/seq: the versions read
	parties  map[string]proof.Party
	tagSizes map[string]int
	control  *control.State
}

func (s *Server) recorder(at time.Time) *recorder {
	return &recorder{
		Resolver: s.resolver, at: at,
		records: map[string]store.Stored{}, commits: map[string]repo.Committed{}, parties: map[string]proof.Party{}, tagSizes: map[string]int{},
	}
}

func (r *recorder) keep(sts ...store.Stored) {
	for i := range sts {
		r.records[sts[i].URI] = sts[i]
	}
}

// keepCommits records the history an evaluation read through a record's
// versions.
func (r *recorder) keepCommits(cs ...repo.Committed) {
	for _, c := range cs {
		r.commits[fmt.Sprintf("%s/%d", c.DID, c.Seq)] = c
	}
}

func (r *recorder) Record(ctx context.Context, uri string) (*delegation.Stored, error) {
	org, collection, rkey, err := delegation.ParseURI(uri)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", store.ErrNotFound, err)
	}
	if collection != delegation.CollectionDelegation && collection != delegation.CollectionRole {
		return nil, fmt.Errorf("%w: %s is not a delegation or role", store.ErrNotFound, uri)
	}
	st, err := r.Store.Current(ctx, org, collection, rkey)
	if store.IsNotFound(err) {
		return nil, fmt.Errorf("%w: %s", store.ErrNotFound, uri)
	}
	if err != nil {
		return nil, resolveErr(err)
	}
	r.keep(*st)
	return stored(org, st)
}

func (r *recorder) Memberships(ctx context.Context, tag, vehicle string) ([]delegation.Membership, error) {
	org, err := delegation.TagAuthority(tag)
	if err != nil {
		return nil, err
	}
	out, used, err := membershipVersions(ctx, r.Store, org, tag, vehicle)
	if store.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, resolveErr(err)
	}
	r.keepCommits(used...)
	return out, nil
}

func (r *recorder) TagSize(ctx context.Context, tag string, at time.Time) (int, error) {
	n, err := r.Resolver.TagSize(ctx, tag, at)
	if err == nil {
		r.tagSizes[tag] = n
	}
	return n, err
}

func (r *recorder) Custody(ctx context.Context, org, vehicle, holder string) ([]delegation.CustodyPeriod, error) {
	sts, err := r.Store.Custody(ctx, org, vehicle, holder)
	if err != nil {
		return nil, resolveErr(err)
	}
	r.keep(sts...)
	return custodyOf(sts)
}

func (r *recorder) Roles(ctx context.Context, org, member string) ([]delegation.Stored, error) {
	out, used, err := roleVersions(ctx, r.Store, org, member)
	if store.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, resolveErr(err)
	}
	r.keepCommits(used...)
	return out, nil
}

func (r *recorder) ControlState(ctx context.Context, vehicle string) (*control.State, error) {
	if r.control != nil { // the one vehicle, and one state for all of the proof
		return r.control, nil
	}
	state, err := r.Resolver.ControlState(ctx, vehicle)
	if err == nil {
		r.control = state
	}
	return state, err
}

func (r *recorder) Opening(ctx context.Context, vehicle string, era uint64, controller string) (*control.Opening, error) {
	o, used, err := openingVersion(ctx, r.Store, vehicle, era, controller)
	if store.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, resolveErr(err)
	}
	r.keepCommits(used...)
	return o, r.found(ctx, vehicle, o)
}

func (r *recorder) Party(ctx context.Context, did string) (delegation.Party, error) {
	p, err := r.Resolver.Party(ctx, did)
	if err == nil {
		r.parties[did] = proof.PartyOf(p)
	}
	return p, err
}

func (r *recorder) Exclusives(ctx context.Context, vehicle string, at time.Time) ([]delegation.ExclusiveHold, error) {
	state, err := r.ControlState(ctx, vehicle)
	if err != nil {
		return nil, err
	}
	sts, err := r.exclusives(ctx, state, vehicle, r.at, nil)
	if err != nil {
		return nil, err
	}
	r.keep(sts...)
	return holdsOf(sts, at)
}

var _ delegation.Resolver = (*recorder)(nil)

// proof bundles the transcript: the commit behind every record read, the
// tombstone commit of each one that was revoked, the key of every org those
// commits came from, and what the evaluation asserted and concluded.
func (r *recorder) proof(ctx context.Context, signer repo.Signer, uri, vehicle string, cov *delegation.Coverage) (*proof.Proof, error) {
	p := &proof.Proof{
		Delegation: uri, Vehicle: vehicle, At: r.at, Coverage: cov,
		Keys: map[string]string{}, Commits: []repo.Committed{}, Control: r.control,
		Parties: r.parties, TagSizes: r.tagSizes,
	}
	if p.Control == nil {
		// A chain that failed before reaching its root never asked; the proof
		// still names the vehicle's era log so the verifier has one to anchor.
		state, err := r.Resolver.ControlState(ctx, vehicle)
		if err != nil {
			return nil, err
		}
		p.Control = state
	}
	seen := map[string]bool{}
	for _, st := range r.records {
		org, _, _, err := delegation.ParseURI(st.URI)
		if err != nil {
			return nil, err
		}
		if _, ok := p.Keys[org]; !ok {
			key, err := signer.PublicKey(ctx, org)
			if err != nil {
				return nil, resolveErr(err)
			}
			p.Keys[org] = key
		}
		seqs := []int64{st.Seq}
		if st.Tombstone != nil {
			seqs = append(seqs, st.Tombstone.Seq)
		}
		for _, seq := range seqs {
			key := fmt.Sprintf("%s/%d", org, seq)
			if seen[key] {
				continue
			}
			seen[key] = true
			c, err := r.commitAt(ctx, org, seq)
			if err != nil {
				return nil, err
			}
			p.Commits = append(p.Commits, *c)
		}
	}
	for key, c := range r.commits {
		if seen[key] {
			continue
		}
		seen[key] = true
		if _, ok := p.Keys[c.DID]; !ok {
			k, err := signer.PublicKey(ctx, c.DID)
			if err != nil {
				return nil, resolveErr(err)
			}
			p.Keys[c.DID] = k
		}
		p.Commits = append(p.Commits, c)
	}
	sort.Slice(p.Commits, func(i, j int) bool {
		if p.Commits[i].DID != p.Commits[j].DID {
			return p.Commits[i].DID < p.Commits[j].DID
		}
		return p.Commits[i].Seq < p.Commits[j].Seq
	})
	return p, nil
}

// commitAt reads one commit of org's log.
func (r *recorder) commitAt(ctx context.Context, org string, seq int64) (*repo.Committed, error) {
	commits, err := r.Store.Commits(ctx, org, seq-1, 1)
	if err != nil {
		return nil, resolveErr(err)
	}
	if len(commits) != 1 || commits[0].Seq != seq {
		return nil, resolveErr(fmt.Errorf("%s has no commit at seq %d", org, seq))
	}
	return &commits[0], nil
}

// proof serves GET /orgs/:org/delegations/:rkey/proof?vehicle= (plan §3.4):
// the coverage proof for one delegation over one vehicle, evaluated now. The
// delegation's recipient may fetch it, since it is their access being proven,
// and so may the org. An evaluation that refuses answers as /authorize would,
// with the code; there is no proof of what was not granted.
func (s *Server) proof(c *fiber.Ctx) error {
	ctx := c.Context()
	org, _, rkey := params(c)
	vehicle := strings.Clone(c.Query("vehicle"))
	if !isDID(vehicle) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "vehicle must be a DID"})
	}
	cur, err := s.repo.Get(ctx, org, delegation.CollectionDelegation, rkey)
	if err != nil {
		return s.fail(c, err)
	}
	st, err := stored(org, cur)
	if err != nil {
		return s.fail(c, err)
	}
	if err := s.partyTo(ctx, org, caller(c), &st.Record); err != nil {
		return s.fail(c, err)
	}

	rec := s.recorder(s.repo.now())
	ev := &delegation.Evaluator{Resolver: rec}
	cov, err := ev.Coverage(ctx, st.URI, vehicle, rec.at)
	if err != nil {
		return s.refuse(c, s.log, st.URI, err)
	}
	p, err := rec.proof(ctx, s.repo.Signer, st.URI, vehicle, cov)
	if err != nil {
		return s.fail(c, err)
	}
	s.log.Info().Str("uri", st.URI).Str("vehicle", vehicle).Str("by", caller(c)).Int("commits", len(p.Commits)).Msg("coverage proof served")
	return c.JSON(p)
}

// partyTo admits a caller to the routes about one delegation: its recipient,
// the org whose repository holds it, and that org's org:admin, who reads
// every record there already. Anyone else is told the delegation is not
// found, as for a key never written: a refusal would confirm the grant and
// name its parties to anyone who guessed the key.
func (s *Server) partyTo(ctx context.Context, org, caller string, rec *delegation.Record) error {
	if caller == org || caller == rec.To {
		return nil
	}
	r, err := s.reader(ctx, org, caller)
	switch {
	case errors.Is(err, ErrForbidden):
		return store.ErrNotFound
	case err != nil:
		return err
	case !r.all:
		return store.ErrNotFound
	}
	return nil
}

// Descendant is one entry of the consent transparency view (spec §9.3): a
// delegation that chains, directly or through others, from the root asked
// about, and what it gives over the vehicle now.
type Descendant struct {
	URI   string `json:"uri"`
	From  string `json:"from"`
	To    string `json:"to"`
	Depth int    `json:"depth"`
	// Basis is the record's own basis, which names the descendant it chains
	// through, or the root.
	Basis     []string          `json:"basis"`
	Covers    delegation.Covers `json:"covers"`
	Abilities []string          `json:"abilities"`
	Purpose   string            `json:"purpose,omitempty"`
	// Coverage is what the record gives over the vehicle now, or nil when it
	// gives nothing, with Refused saying why in the codes /authorize uses.
	Coverage *delegation.Coverage `json:"coverage,omitempty"`
	Refused  string               `json:"refused,omitempty"`
}

// descendants serves GET /orgs/:org/delegations/:rkey/descendants?vehicle=
// (plan §3.4): every delegation on this host that chains from the given one,
// breadth first to the chain depth limit, each resolved over the vehicle. It
// is for the delegation's from, the owner who consented, so they can see
// every party with access to their car through it, and for its to, so a
// recipient that passed the grant on sees what it passed on. That shows the
// recipient nothing it does not already reach: a descendant that evaluates
// was issued by the recipient or below one of its grants. A descendant that
// no longer evaluates is still listed, with the reason, since what the recipient
// wrote under the grant is part of what either party is entitled to see.
func (s *Server) descendants(c *fiber.Ctx) error {
	org, _, rkey := params(c)
	vehicle := strings.Clone(c.Query("vehicle"))
	if !isDID(vehicle) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "vehicle must be a DID"})
	}
	cur, err := s.repo.Get(c.Context(), org, delegation.CollectionDelegation, rkey)
	if err != nil {
		return s.fail(c, err)
	}
	st, err := stored(org, cur)
	if err != nil {
		return s.fail(c, err)
	}
	if err := s.partyTo(c.Context(), org, caller(c), &st.Record); err != nil {
		return s.fail(c, err)
	}

	at := s.repo.now()
	out, err := s.walkDescendants(c.Context(), s.evaluator(), []Descendant{{URI: cur.URI, To: st.Record.To}}, vehicle, at, map[string]bool{cur.URI: true})
	if err != nil {
		return s.fail(c, err)
	}
	return c.JSON(fiber.Map{"root": cur.URI, "vehicle": vehicle, "at": at, "descendants": out})
}

// vehicles serves GET /orgs/:org/delegations/:rkey/vehicles[?after=&limit=]:
// the vehicles the delegation covers now, each with what it gives there. A
// grant over a tag, or one inheriting such a grant, names no vehicle, and
// /proof, /authorize and /me/delegations?vehicle= all start from one, so
// without this its recipient cannot learn which cars it may ask about. It is
// for the delegation's to and for the org that holds it, as /proof is.
//
// Only vehicles the delegation covers are listed: a recipient learns about
// the cars its grant reaches and nothing else, so a car that left the tag
// under afterRemoval drop, or was sold under afterTransfer drop, is not
// there. Pages are ordered by vehicle DID and filled with covered vehicles,
// reading past the rest, so the last vehicle is the cursor for the next.
func (s *Server) vehicles(c *fiber.Ctx) error {
	org, _, rkey := params(c)
	cur, err := s.repo.Get(c.Context(), org, delegation.CollectionDelegation, rkey)
	if err != nil {
		return s.fail(c, err)
	}
	st, err := stored(org, cur)
	if err != nil {
		return s.fail(c, err)
	}
	if err := s.partyTo(c.Context(), org, caller(c), &st.Record); err != nil {
		return s.fail(c, err)
	}

	candidates, err := s.candidates(c.Context(), &st.Record, 1)
	if err != nil {
		return s.fail(c, err)
	}
	at := s.repo.now()
	ev := s.evaluator()
	after, limit := c.Query("after"), s.limit(c)
	out := []*delegation.Coverage{}
	resp := fiber.Map{"delegation": st.URI, "at": at}
	from := sort.Search(len(candidates), func(i int) bool { return candidates[i] > after })
	for i := from; i < len(candidates); i++ {
		vehicle := candidates[i]
		cov, err := ev.Coverage(c.Context(), st.URI, vehicle, at)
		tooMany := errors.Is(err, store.ErrTooMany)
		switch {
		case tooMany && i > from:
			// Those before it may have left it too little: the next page begins with it.
			resp["next"] = candidates[i-1]
		case tooMany:
			resp["unread"] = []string{vehicle}
		case err == nil:
			out = append(out, cov)
		case errors.Is(err, ErrResolve):
			return s.fail(c, err)
		}
		if tooMany || len(out) == limit {
			if resp["next"] == nil && i+1 < len(candidates) {
				resp["next"] = vehicle
			}
			break
		}
	}
	resp["vehicles"] = out
	return c.JSON(resp)
}

// candidates is every vehicle rec could cover, sorted: its vehicle, its tag's
// members past and present, or for covers.inherit the candidates of its
// bases, as the evaluator follows them. A tag in a repository this host does
// not serve has no candidates here, as it has no memberships to the
// evaluator.
func (s *Server) candidates(ctx context.Context, rec *delegation.Record, depth int) ([]string, error) {
	switch {
	case rec.Covers.Vehicle != "":
		return []string{rec.Covers.Vehicle}, nil
	case rec.Covers.Tag != "":
		org, err := delegation.TagAuthority(rec.Covers.Tag)
		if err != nil {
			return nil, err
		}
		vehicles, err := s.repo.Store.TagVehicles(ctx, org, rec.Covers.Tag)
		if store.IsNotFound(err) {
			return nil, nil
		}
		return vehicles, err
	case depth >= delegation.DefaultPolicy().MaxChainDepth:
		return nil, nil
	}
	var all []string
	for _, uri := range rec.Basis {
		parent, err := s.resolver.Record(ctx, uri)
		if store.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		vehicles, err := s.candidates(ctx, &parent.Record, depth+1)
		if err != nil {
			return nil, err
		}
		all = append(all, vehicles...)
	}
	sort.Strings(all)
	return slices.Compact(all), nil
}

// walkDescendants lists every delegation on this host that chains from the
// roots, breadth first to the chain depth limit, each resolved over vehicle
// at time at. Below each are the records of whom it is to, as nobody else can
// pass it on, and what another org wrote under its name isn't read. seen holds what is already listed, the roots included, so a
// record reached twice is listed once.
func (s *Server) walkDescendants(ctx context.Context, ev *delegation.Evaluator, roots []Descendant, vehicle string, at time.Time, seen map[string]bool) ([]Descendant, error) {
	maxDepth := delegation.DefaultPolicy().MaxChainDepth
	out := []Descendant{}
	frontier := roots
	for depth := 2; depth <= maxDepth && len(frontier) > 0; depth++ {
		var next []Descendant
		for _, above := range frontier {
			sts, err := s.repo.Store.DelegationsWithBasis(ctx, above.To, above.URI)
			if err != nil {
				return nil, err
			}
			for i := range sts {
				if seen[sts[i].URI] {
					continue
				}
				seen[sts[i].URI] = true
				d, err := s.resolveOver(ctx, ev, &sts[i], depth, vehicle, at)
				if err != nil {
					return nil, err
				}
				out = append(out, d)
				next = append(next, d)
			}
		}
		frontier = next
	}
	return out, nil
}

// resolveOver describes one delegation and what it gives over vehicle at time
// at, or why it gives nothing.
func (s *Server) resolveOver(ctx context.Context, ev *delegation.Evaluator, sto *store.Stored, depth int, vehicle string, at time.Time) (Descendant, error) {
	org, _, _, err := delegation.ParseURI(sto.URI)
	if err != nil {
		return Descendant{}, err
	}
	st, err := stored(org, sto)
	if err != nil {
		return Descendant{}, err
	}
	d := Descendant{
		URI: st.URI, From: st.Record.From, To: st.Record.To, Depth: depth,
		Basis: st.Record.Basis, Covers: st.Record.Covers, Abilities: st.Record.Abilities, Purpose: st.Record.Purpose,
	}
	cov, err := ev.Coverage(ctx, st.URI, vehicle, at)
	switch {
	case err == nil:
		d.Coverage = cov
	case errors.Is(err, ErrResolve):
		return Descendant{}, err
	default:
		d.Refused = codeOf(err)
	}
	return d, nil
}

// vehicleAccess serves GET /orgs/:org/vehicles/:vehicle/access: who the org
// has given a way to the vehicle. The roots are the org's live delegations
// over the vehicle itself or over any tag it has a membership in, current or
// ended, since a grant over a tag the car has left still reaches the history
// it gathered there. Below each root is everything that chains from it, as
// /descendants lists it, each resolved over the vehicle now. It is for the
// org and for org:admin, who read every root already.
//
// Roles are not listed: a member acts for the org, under its grants, not as a
// party of their own.
func (s *Server) vehicleAccess(c *fiber.Ctx) error {
	org, _, _ := params(c)
	vehicle := strings.Clone(c.Params("vehicle"))
	if !isDID(vehicle) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "vehicle must be a DID"})
	}
	r, err := s.reader(c.Context(), org, caller(c))
	if err != nil {
		return s.fail(c, err)
	}
	if err := r.requireAdmin(); err != nil {
		return s.fail(c, err)
	}
	tags, err := s.repo.Store.VehicleTags(c.Context(), org, vehicle)
	if err != nil {
		return s.fail(c, err)
	}

	at := s.repo.now()
	ev := s.evaluator()
	out := []Descendant{}
	seen := map[string]bool{}
	var roots []Descendant
	for _, target := range append([]string{vehicle}, tags...) {
		sts, err := s.repo.Store.DelegationsOver(c.Context(), org, target)
		if err != nil {
			return s.fail(c, err)
		}
		for i := range sts {
			if seen[sts[i].URI] {
				continue
			}
			seen[sts[i].URI] = true
			d, err := s.resolveOver(c.Context(), ev, &sts[i], 1, vehicle, at)
			if err != nil {
				return s.fail(c, err)
			}
			out = append(out, d)
			roots = append(roots, d)
		}
	}
	below, err := s.walkDescendants(c.Context(), ev, roots, vehicle, at, seen)
	if err != nil {
		return s.fail(c, err)
	}
	return c.JSON(fiber.Map{"vehicle": vehicle, "at": at, "tags": tags, "access": append(out, below...)})
}
