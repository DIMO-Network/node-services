package orghost

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"
)

// Limits on what POST /authorize takes, from every caller. Customer nodes call
// it, and what a request names is evaluated, logged, and asked of the
// directory.
const (
	// maxAuthorizeAbilities is well over the abilities there are, about twenty;
	// din asks for one at a time and vt for a signal's few.
	maxAuthorizeAbilities = 64
	maxAbilityLength      = 128
	// maxDIDLength is generous for a DID that names a vehicle, which the
	// directory holds. A caller or an app may also be a did:key, the longest
	// DID there is.
	maxDIDLength    = 2048
	maxCallerLength = didkey.MaxLength
	// maxURILength is a repository DID, a collection and a record key.
	maxURILength = maxDIDLength + 1024
	// maxAuthorizeBody holds a request at every limit above.
	maxAuthorizeBody = 32 << 10
)

// vehicleDID is DID syntax. The vehicle goes into a directory URL, so it may
// hold nothing that would change which URL that is, nor an encoded slash, which
// a proxy on the way may decode (encodedSlash).
var vehicleDID = regexp.MustCompile(`^did:[a-z0-9]+:(?:[A-Za-z0-9._:-]|%[0-9A-Fa-f]{2})+$`)

var encodedSlash = regexp.MustCompile(`%(?:2[Ff]|5[Cc])`)

// AuthorizeRequest is the body of POST /authorize (plan §3.3): the delegation
// the caller is exercising, who they are, over which vehicle, for what. With
// no URI the caller is asking as the vehicle's controller. With AnyGrant and
// no URI, the host finds the authority itself: the caller's controller root or
// any delegation to it, or to an org it has a role in. That is how din checks
// a source, which sends data about many cars under one identity token and
// never names a grant (docs/2026-10-24-sources.md).
type AuthorizeRequest struct {
	URI       string   `json:"uri"`
	AnyGrant  bool     `json:"anyGrant,omitempty"`
	Caller    string   `json:"caller"`
	ClientID  string   `json:"clientId,omitempty"`
	Vehicle   string   `json:"vehicle"`
	Abilities []string `json:"abilities"`
	// TagQuestion, with a tag in place of Vehicle, asks about the delegation
	// at URI over the whole tag it covers.
	TagQuestion
	// At is refused in v1: evaluation is at the host clock, and nobody is yet
	// allowed to ask about the past.
	At *time.Time `json:"at,omitempty"`
	// Background is that the question comes from something that the vehicle sent, and
	// not from anybody who waits for the answer (asBackground).
	Background bool `json:"background,omitempty"`
}

// AuthorizeResponse is delegation.Coverage plus the time it was evaluated at,
// which is what the issuer sets a token's lifetime from, and the vehicle's
// control era in force at that time.
//
// The issuer binds each grant to Era, and the data service refuses a grant
// whose era is no longer in force, so a token minted before a sale stops
// reading the car once it changes hands (spec 2026-12-02 decision 46). Era is
// absent when no era is in force, as once a tombstone takes effect, and on a
// hard-deleted vehicle while an era the delete covers is still in force (eraAt). It is a
// pointer because the genesis era is number 0, which must not read as absent.
type AuthorizeResponse struct {
	*delegation.Coverage
	At  time.Time `json:"at"`
	Era *uint64   `json:"era,omitempty"`
}

// controlWitness pins the first control state a request reads for a vehicle:
// every later read of that vehicle in the same request gets the same state, the
// lookup of exclusive holds among them, and the answer's era is that state's. One
// request then evaluates against one state. A cache that expires or is replaced
// mid-request cannot pair the seller's coverage with the buyer's era (which the
// data service would accept), nor one attempt of an anyGrant search with
// another's, nor a grant under one controller with the holds under another.
//
// asked is the abilities that the request is about, if it is about some only. When
// there are too many claims to look at, those that can matter for these are enough
// to grant it. They are not enough to say why it is refused: then cut is the error
// to answer with. History alone waits for no claim, and is refused without them.
type controlWitness struct {
	*Resolver
	states map[string]*control.State
	asked  []string
	cut    error
	// openings are those that were read. Every root asks for the same ones, and a commit
	// that was there stays.
	openings map[openingKey]*control.Opening
}

type openingKey struct {
	vehicle, controller string
	era                 uint64
}

func (r *Resolver) witness() *controlWitness {
	return &controlWitness{Resolver: r, states: map[string]*control.State{}, openings: map[openingKey]*control.Opening{}}
}

func (w *controlWitness) ControlState(ctx context.Context, vehicle string) (*control.State, error) {
	if st := w.states[vehicle]; st != nil {
		return st, nil
	}
	st, err := w.Resolver.ControlState(ctx, vehicle)
	if err == nil {
		w.states[vehicle] = st
	}
	return st, err
}

// Opening is the Resolver's, read once.
func (w *controlWitness) Opening(ctx context.Context, vehicle string, era uint64, controller string) (*control.Opening, error) {
	key := openingKey{vehicle, controller, era}
	o, ok := w.openings[key]
	if ok {
		return o, nil
	}
	o, err := w.Resolver.Opening(ctx, vehicle, era, controller)
	if err == nil {
		w.openings[key] = o
	}
	return o, err
}

// Exclusives is the Resolver's, under the pinned state.
func (w *controlWitness) Exclusives(ctx context.Context, vehicle string, at time.Time) ([]delegation.ExclusiveHold, error) {
	state, err := w.ControlState(ctx, vehicle)
	if err != nil {
		return nil, err
	}
	sts, err := w.exclusives(ctx, state, vehicle, at, nil)
	if errors.Is(err, store.ErrTooMany) && len(liveOf(w.asked)) > 0 {
		w.cut = err
		sts, err = w.exclusives(ctx, state, vehicle, at, w.asked)
	}
	if err != nil {
		return nil, err
	}
	return holdsOf(sts, at)
}

// eraAt is the number of the era in force at at, or nil when none is. It is
// EraAt and not Current, because a transfer may take effect a few minutes
// after the directory accepts it, and until then the seller still holds the
// car. A tombstone likewise closes the final era only at its effectiveAt, and
// until then the evaluator answers from that era, so the answer must name it.
//
// A hard delete is the exception: the evaluator refuses every era the delete
// covers (EraHardDeleted) from the moment the directory accepts the
// tombstone, so anything it still answers is an earlier, protected era's
// history. Naming a refused era there would bind a seller's
// grant to the era the data service refuses outright, until the tombstone took
// effect. The tombstone is terminal, so the binding protects nothing: the
// answer carries no era, and the data service clips an era-less grant at
// hardDeletedFrom.
func eraAt(st *control.State, at time.Time) *uint64 {
	e := st.EraAt(at)
	if e == nil {
		return nil
	}
	if st.EraHardDeleted(e.Number) {
		return nil
	}
	n := e.Number
	return &n
}

// Refusal codes on a 403 from /authorize. They are the evaluator's errors by
// name, so the issuer can tell "somebody is driving" from "never granted"
// without parsing prose.
const (
	CodeNotCovered       = "not_covered"
	CodeExclusiveHold    = "exclusive_hold"
	CodeUnauthorized     = "unauthorized"
	CodeRevoked          = "revoked"
	CodeNotValid         = "not_valid"
	CodeClientNotAllowed = "client_not_allowed"
	CodeNotNarrowing     = "not_narrowing"
	CodeChainTooDeep     = "chain_too_deep"
	CodeLienNotAllowed   = "lien_not_allowed"
	CodeSelfDealing      = "self_dealing"
	CodeExceedsRole      = "exceeds_role"
	// CodeDeleted is a hard-deleted vehicle's deleted eras (delegation.ErrDeleted).
	CodeDeleted = "deleted"
	// CodeDenied is any other evaluation refusal: an invalid record in the
	// chain, an author who lacked authority, a cycle.
	CodeDenied = "denied"
)

var refusalCodes = []struct {
	err  error
	code string
}{
	{delegation.ErrExclusiveHold, CodeExclusiveHold},
	{delegation.ErrNotCovered, CodeNotCovered},
	{delegation.ErrUnauthorized, CodeUnauthorized},
	{delegation.ErrRevoked, CodeRevoked},
	{delegation.ErrNotValid, CodeNotValid},
	{delegation.ErrClientNotAllowed, CodeClientNotAllowed},
	{delegation.ErrNotNarrowing, CodeNotNarrowing},
	{delegation.ErrChainTooDeep, CodeChainTooDeep},
	{delegation.ErrLienNotAllowed, CodeLienNotAllowed},
	{delegation.ErrSelfDealing, CodeSelfDealing},
	{delegation.ErrExceedsRole, CodeExceedsRole},
	{delegation.ErrDeleted, CodeDeleted},
}

// mayAuthorize reports whether the caller may call /authorize: one of the
// configured issuer DIDs, signed in at this host's own issuer, or a DID of a
// registered customer node, signed in at that node's own dauth. A node's DID
// signed in at this host's issuer is refused: its key is the node's, so the
// node could get such a token whenever it liked, and nothing in the token would
// say which node to limit or to name in the log.
func (s *Server) mayAuthorize(c *fiber.Ctx) bool {
	if node := callerNode(c); node != "" {
		return s.registry.NodeHolds(node, caller(c))
	}
	return s.issuers[caller(c)]
}

// authorize runs the evaluator for the issuer (plan §1 decision A). The caller
// is dauth, din or vt (mayAuthorize); the principal being authorized is in the
// body, because the caller is the one that authenticated them.
//
// So a customer node can ask about any principal, not only its own users. That
// is accepted, and traceable: every answer to a registered node is logged with
// its node id, the principal and the vehicle.
func (s *Server) authorize(c *fiber.Ctx) error {
	if !s.mayAuthorize(c) {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "only a configured issuer may call /authorize"})
	}
	var req AuthorizeRequest
	// The body as sent, which limitAuthorizeBody measured.
	if err := json.Unmarshal(c.Request().Body(), &req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": fmt.Sprintf("invalid JSON: %v", err)})
	}
	if err := req.validate(); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	req.own()
	log, node := s.log, callerNode(c)
	if req.Background {
		asBackground(c.Context().SetUserValue, node) // one for this host's own issuers
	}
	if node != "" {
		log = log.With().Str("node", node).Logger()
	}

	// A node is one asker, whichever of its DIDs asks and for whom. An own issuer asks for
	// everybody, so there each caller is one. Those questions that a reading caused are
	// another, or the caller's own would take longer when a vehicle just sent something.
	who := "node " + node
	if node == "" {
		who = fmt.Sprint(caller(c), " for ", req.Caller, " ", req.Background)
	}
	ctx, cancel := context.WithTimeout(c.Context(), s.questionTime)
	defer cancel()
	// take is a turn of the asker's until the question is answered.
	var taken []func()
	defer func() {
		for _, done := range taken {
			done()
		}
	}()
	take := func(of *turns) error {
		done, ok := of.take(ctx, who)
		switch {
		case ok:
			taken = append(taken, done)
			return nil
		case node != "":
			if s.nodeLimits.logged.AllowN("turns "+node, s.repo.now(), 1) {
				log.Warn().Msg("registered node has more questions than are answered at once")
			}
			return resolveErr(store.ErrBusy)
		}
		// busy would stop the issuer's questions for others as well.
		return fmt.Errorf("%w: more questions about one caller than are answered at once", ErrResolve)
	}
	if err := take(s.turns); err != nil {
		return s.refuse(c, log, req.URI, err)
	}
	store.SetPace(ctx, &store.Pace{Statements: ordinaryStatements, Bytes: ordinaryBytes, Turn: func() error { return take(s.costly) }})

	at := s.repo.now()
	if req.Tag != "" {
		return s.authorizeTag(c, ctx, log, req, at)
	}
	cov, witness, err := s.answer(ctx, req, at)
	if err != nil {
		if node == "" && errors.Is(err, store.ErrBusy) {
			// As with the turns: there is no answer to this one question.
			err = fmt.Errorf("%w: %v", ErrResolve, err)
		}
		if node != "" {
			log = log.With().Str("caller", logName(req.Caller)).Str("vehicle", logName(req.Vehicle)).Logger()
		}
		return s.refuse(c, log, req.URI, err)
	}
	line := log.Info().Str("uri", logName(req.URI)).Str("caller", logName(req.Caller)).Str("vehicle", logName(req.Vehicle)).Strs("abilities", logAbilities(req.Abilities))
	if cov.RecoveryUsed {
		// The one operation that overrides somebody's custody (§12.2); the issuer
		// logs it too, but the host is where the record of it is kept.
		line = line.Bool("recoveryUsed", true)
	}
	line.Msg("authorized")
	return c.JSON(AuthorizeResponse{Coverage: cov, At: at, Era: eraAt(witness.states[req.Vehicle], at)})
}

// requestBudget is what one request may read, but for the pages of lists. One that
// looks at several things that have nothing to do with each other may read as much for
// each (store.Unkept). A real question needs some dozens of records.
var requestBudget = store.Budget{Bytes: 8 << 20, Histories: 2000}

// What requests may hold together: under a third of the usual 256 MiB, as
// a record takes about three times its size while it is looked at. Some requests
// may take all they can at once, and leave room for some hundred usual ones.
//
// The questions of issuers have a part of it, and so do the requests that take
// something away, which nothing else may use. One caller has a part of each part,
// enough for the largest request there; an issuer of this host's own asks for
// everybody and has no such limit.
type memories struct{ authorize, revoke, rest *store.Memory }

func newMemories() memories {
	return memories{
		authorize: &store.Memory{All: 24 << 20, Large: 16 << 20, Each: 12 << 20},
		revoke:    &store.Memory{All: 20 << 20, Large: 16 << 20, Each: 8 << 20},
		rest:      &store.Memory{All: 32 << 20, Large: 20 << 20, Each: 16 << 20},
	}
}

// of is the part a request begins with. authenticateIssuer gives a question its own,
// and a write or revoke-authored-by has another once it is known to revoke.
func (m *memories) of(c *fiber.Ctx) *store.Memory {
	if c.Method() == fiber.MethodDelete {
		return m.revoke
	}
	return m.rest
}

const authorizePath = "/authorize"

// answer evaluates req, under the control state that the witness then has.
func (s *Server) answer(ctx context.Context, req AuthorizeRequest, at time.Time) (cov *delegation.Coverage, witness *controlWitness, err error) {
	witness = s.resolver.witness()
	witness.asked = req.Abilities
	// Why there is no history is worth as many reads as the answer, once.
	aside, done := store.Aside(ctx)
	defer done()
	ev := &delegation.Evaluator{
		Resolver:  witness,
		ForReason: func(context.Context) context.Context { return aside },
		TooMuch:   func(err error) bool { return errors.Is(err, store.ErrTooMany) },
	}
	switch {
	case req.AnyGrant:
		cov, err = s.authorizeAny(ctx, ev, req, at)
	case req.URI == "":
		cov, err = s.authorizeController(ctx, ev, req, at)
	default:
		cov, err = ev.Authorize(ctx, req.URI, req.Caller, req.ClientID, req.Vehicle, req.Abilities, at)
	}
	if err != nil && witness.cut != nil {
		err = witness.cut
	}
	if err != nil && ctx.Err() != nil {
		// What it was waiting for may be the directory, or the database.
		err = fmt.Errorf("%w: %w for the time of one question, or a slow answer: %v", ErrResolve, store.ErrTooMany, err)
	}
	return cov, witness, err
}

// authorizeController answers a request that names no delegation: the caller
// asks to use the vehicle as its controller, or as a member of an org that
// controls it (spec §7, the implicit root). The orgs it may act for are those
// that gave it a role on this host; the evaluator checks each role.
//
// The controller now comes first. What a former one wrote is read only when that gives
// nothing for now, so nobody whom it lets waits for it.
func (s *Server) authorizeController(ctx context.Context, ev *delegation.Evaluator, req AuthorizeRequest, at time.Time) (*delegation.Coverage, error) {
	state, err := ev.Resolver.ControlState(ctx, req.Vehicle)
	if err != nil {
		return nil, err
	}
	live, former, err := s.resolver.controllers(ctx, state, req.Vehicle, at)
	if err != nil {
		return nil, err
	}
	no := refusal{at: at, asked: (*delegation.Coverage)(nil).Lacks(req.Abilities)}
	if cov, err := no.part(ctx, func() (*delegation.Coverage, error) { return s.asController(ctx, ev, req, live, at) }); cov != nil || err != nil {
		return cov, err
	}
	if historical(state, req) && no.wantsPast() {
		if cov, err := s.asFormer(ctx, ev, req, former, at, &no); cov != nil || err != nil {
			return cov, err
		}
	}
	return no.answer(req.Vehicle)
}

// refusal collects why nothing covered all of asked for at so far.
type refusal struct {
	at    time.Time
	asked []string
	// past is that former controllers are looked at, who give nothing for at.
	past bool
	// best is what gives the most that was found (Coverage.More), and the first of equals.
	best          *delegation.Coverage
	hold, deleted error
	// cut is that not everything could be looked at.
	cut bool
}

// or is cov, err when nothing can give more than cov, or the search has to end. An err
// that says no is noted, and so is a cov with less, and both are nil then.
func (r *refusal) or(cov *delegation.Coverage, err error) (*delegation.Coverage, error) {
	switch {
	case err == nil:
		if cov == nil {
			return nil, nil
		}
		if len(cov.LacksAt(r.asked, r.at)) == 0 || r.past && len(cov.Lacks(r.asked)) == 0 {
			return cov, nil
		}
		if cov.More(r.best, r.asked, r.at) {
			r.best = cov
		}
	case errors.Is(err, ErrResolve):
		return nil, err
	case errors.Is(err, delegation.ErrExclusiveHold) && r.hold == nil:
		r.hold = err
	case errors.Is(err, delegation.ErrDeleted) && r.deleted == nil:
		r.deleted = err
	}
	return nil, nil
}

// wantsPast is whether former controllers could give more than was found so far. They
// give nothing but history of their own time, so only when nothing was found for now.
func (r *refusal) wantsPast() bool {
	r.past = len(r.best.LacksAt(r.asked, r.at)) == len(r.asked)
	return r.past && r.gains(liveOf(r.asked))
}

// gains is whether what lacks only these of asked could be more than was found so far:
// more for now, as long as that is looked for.
func (r *refusal) gains(lacks []string) bool {
	found := r.best.LacksAt(r.asked, r.at)
	if r.past {
		found = r.best.Lacks(r.asked)
	}
	return r.best == nil || len(lacks) < len(found)
}

// wants is whether the grant g could be more than was found so far, by the abilities in
// it. So a caller with many grants doesn't have each of them judged for less.
func (r *refusal) wants(g store.Stored) bool {
	if r.best == nil {
		return true
	}
	rec, err := odrl.Decode(g.Record)
	return err == nil && r.gains(slices.DeleteFunc(slices.Clone(r.asked), func(a string) bool { return slices.Contains(rec.Abilities, a) }))
}

// part looks in one of the places an answer may come from: the controller's roles, its
// grants, and the same of those before it. Each has the whole limit of a request, and
// keeps nothing for the next, since what is in one says nothing about another. One
// with more than that is noted as cut.
func (r *refusal) part(ctx context.Context, look func() (*delegation.Coverage, error)) (*delegation.Coverage, error) {
	defer store.Unkept(ctx)()
	cov, err := r.or(look())
	if errors.Is(err, store.ErrTooMany) {
		r.cut = true
		return nil, nil
	}
	return cov, err
}

// answer is the best that was found, or else the refusal that says the most about the vehicle rather than about any
// one grant: somebody holding it exclusively, then its hard delete (deleted, which
// reaches the caller only through a root in the deleted era), and otherwise
// not_covered. A caller with many grants would learn nothing from hearing that one
// of them, picked by order, was revoked. When not everything could be looked at,
// one of the others may cover, so that is an error and no refusal.
func (r *refusal) answer(vehicle string) (*delegation.Coverage, error) {
	switch {
	case r.best != nil:
		return r.best, nil
	case r.cut:
		return nil, fmt.Errorf("%w: %w over %s, and none of those looked at covers it", ErrResolve, store.ErrTooMany, vehicle)
	}
	return nil, cmp.Or(r.hold, r.deleted, delegation.ErrNotCovered)
}

// asFormer is asController for former controllers, one by one and each with a share of
// what may be read, so that one who wrote too many roles to read them all hides
// nothing of the others'. Those who never gave the caller a role have no share: there is
// nothing of theirs to be read.
func (s *Server) asFormer(ctx context.Context, ev *delegation.Evaluator, req AuthorizeRequest, former []string, at time.Time, no *refusal) (*delegation.Coverage, error) {
	return no.part(ctx, func() (*delegation.Coverage, error) {
		acting, err := s.repo.Store.ActingFor(ctx, req.Caller, former)
		if err != nil {
			return nil, resolveErr(err)
		}
		former = slices.DeleteFunc(slices.Clone(former), func(org string) bool { return org != req.Caller && !slices.Contains(acting, org) })
		for i, org := range former {
			done := store.Share(ctx, len(former)-i)
			cov, err := no.or(ev.AuthorizeController(ctx, req.Caller, []string{org}, req.Vehicle, req.Abilities, at))
			done()
			if errors.Is(err, store.ErrTooMany) {
				no.cut, err = true, nil
			}
			if cov != nil || err != nil {
				return cov, err
			}
		}
		return nil, nil
	})
}

// asController is authorizeController given the vehicle's controllers. A role from
// anybody else is not looked at: anybody can give the caller one.
func (s *Server) asController(ctx context.Context, ev *delegation.Evaluator, req AuthorizeRequest, controllers []string, at time.Time) (*delegation.Coverage, error) {
	orgs, err := s.repo.Store.ActingFor(ctx, req.Caller, controllers)
	if err != nil {
		return nil, resolveErr(err)
	}
	return ev.AuthorizeController(ctx, req.Caller, orgs, req.Vehicle, req.Abilities, at)
}

// liveOf returns those of abilities that aren't about history.
func liveOf(abilities []string) []string {
	return slices.DeleteFunc(slices.Clone(abilities), func(a string) bool { return delegation.ClassOf(a) == delegation.Historical })
}

// historical is whether a former controller's grants may answer req: they lead to
// nothing but the history of its time, and to a hard delete.
func historical(state *control.State, req AuthorizeRequest) bool {
	return state.HardDeleted || slices.ContainsFunc(req.Abilities, func(a string) bool { return delegation.ClassOf(a) == delegation.Historical })
}

// toCaller returns those of grants that are to the caller, or to an org it acts
// for: the caller's own first, then by org.
func (s *Server) toCaller(ctx context.Context, caller string, grants []store.Stored) ([]store.Stored, error) {
	to := map[string]string{} // by URI
	var orgs []string
	for _, g := range grants {
		to[g.URI] = assignee(g)
		if a := to[g.URI]; a != caller && !slices.Contains(orgs, a) {
			orgs = append(orgs, a)
		}
	}
	orgs, err := s.repo.Store.ActingFor(ctx, caller, orgs)
	if err != nil {
		return nil, resolveErr(err)
	}
	grants = slices.DeleteFunc(grants, func(g store.Stored) bool { return to[g.URI] != caller && !slices.Contains(orgs, to[g.URI]) })
	slices.SortStableFunc(grants, func(a, b store.Stored) int {
		x, y := to[a.URI], to[b.URI]
		switch {
		case x == y:
		case x == caller:
			return -1
		case y == caller:
			return 1
		}
		orgOf := func(uri string) string { org, _, _, _ := delegation.ParseURI(uri); return org }
		return cmp.Or(strings.Compare(x, y), strings.Compare(orgOf(a.URI), orgOf(b.URI)), cmp.Compare(a.Seq, b.Seq))
	})
	return slices.CompactFunc(grants, func(a, b store.Stored) bool { return a.URI == b.URI }), nil
}

// assignee is who a stored delegation is to, empty when it can't be read: the
// evaluator refuses those.
func assignee(st store.Stored) string {
	var rec struct {
		Assignee string `json:"assignee"`
	}
	_ = json.Unmarshal(st.Record, &rec)
	return rec.Assignee
}

// authorizeAny answers an AnyGrant request: the root of the controller now first,
// then every delegation to the caller, or to an org it acts for, that a chain from
// it leads to, until one gives all that was asked for now. When none does, the answer is
// the one that gives the most for now, and only when none gives anything for now the one
// that gives the most history, former controllers' grants included. Several aren't
// joined, as a coverage has one chain, which says who gave it.
func (s *Server) authorizeAny(ctx context.Context, ev *delegation.Evaluator, req AuthorizeRequest, at time.Time) (*delegation.Coverage, error) {
	state, err := ev.Resolver.ControlState(ctx, req.Vehicle)
	if err != nil {
		return nil, err
	}
	live, former, err := s.resolver.controllers(ctx, state, req.Vehicle, at)
	if err != nil {
		return nil, err
	}
	no := refusal{at: at, asked: (*delegation.Coverage)(nil).Lacks(req.Abilities)}
	if cov, err := no.part(ctx, func() (*delegation.Coverage, error) { return s.asController(ctx, ev, req, live, at) }); cov != nil || err != nil {
		return cov, err
	}
	// covering is the first of grants to the caller that covers all, nil for none. Once
	// something was too much, each has a share of its own of what is left: they may be to
	// several orgs, and what one of those wrote about the caller is no other's doing.
	covering := func(grants []store.Stored) (*delegation.Coverage, error) {
		grants, err := s.toCaller(ctx, req.Caller, grants)
		for i := 0; err == nil && i < len(grants); i++ {
			if !no.wants(grants[i]) {
				continue
			}
			done := func() {}
			if no.cut {
				done = store.Share(ctx, len(grants)-i)
			}
			var cov *delegation.Coverage
			cov, err = no.or(ev.Authorize(ctx, grants[i].URI, req.Caller, req.ClientID, req.Vehicle, req.Abilities, at))
			done()
			if cov != nil {
				return cov, nil
			}
			if errors.Is(err, store.ErrTooMany) {
				no.cut, err = true, nil
			}
		}
		return nil, err
	}
	// under looks at all grants under roots together. When that is too much it forgets
	// them, and looks at each by itself.
	q := search{vehicle: req.Vehicle, member: req.Caller, at: at}
	under := func(roots []string) (*delegation.Coverage, error) {
		before := no.cut
		no.cut = false
		cov, err := no.part(ctx, func() (*delegation.Coverage, error) {
			grants, err := s.resolver.under(ctx, q, from(roots...), 1)
			if err != nil {
				return nil, err
			}
			return covering(grants)
		})
		if cov == nil && err == nil && no.cut {
			cov, err = no.part(ctx, func() (*delegation.Coverage, error) { return s.resolver.apart(ctx, q, roots, covering) })
		}
		no.cut = no.cut || before
		return cov, err
	}

	if cov, err := under(live); cov != nil || err != nil {
		return cov, err
	}
	// What former controllers wrote is looked at only now: whoever the controller now
	// lets doesn't wait for it, however much it is.
	if historical(state, req) && no.wantsPast() {
		if cov, err := under(former); cov != nil || err != nil {
			return cov, err
		}
		if cov, err := s.asFormer(ctx, ev, req, former, at, &no); cov != nil || err != nil {
			return cov, err
		}
	}
	return no.answer(req.Vehicle)
}

// limitAuthorizeBody refuses a body no valid request has. The server has read
// it by then, up to maxBodyBytes: Fiber has one read limit for the whole app.
func limitAuthorizeBody(c *fiber.Ctx) error {
	if n := len(c.Request().Body()); n > maxAuthorizeBody {
		return c.Status(fiber.StatusRequestEntityTooLarge).JSON(fiber.Map{
			"error": fmt.Sprintf("the body has %d bytes, at most %d are allowed", n, maxAuthorizeBody), "code": "too_large",
		})
	}
	return c.Next()
}

func (r *AuthorizeRequest) validate() error {
	// Lengths first: the checks after them quote what they refuse.
	for _, f := range []struct {
		name, value string
		max         int
	}{
		{"uri", r.URI, maxURILength}, {"caller", r.Caller, maxCallerLength},
		{"clientId", r.ClientID, maxCallerLength}, {"vehicle", r.Vehicle, maxDIDLength},
	} {
		if len(f.value) > f.max {
			return fmt.Errorf("%s has %d bytes, at most %d are allowed", f.name, len(f.value), f.max)
		}
	}
	if len(r.Abilities) > maxAuthorizeAbilities {
		return fmt.Errorf("abilities names %d, at most %d are allowed", len(r.Abilities), maxAuthorizeAbilities)
	}
	for i, a := range r.Abilities {
		if len(a) > maxAbilityLength {
			return fmt.Errorf("abilities[%d] has %d bytes, at most %d are allowed", i, len(a), maxAbilityLength)
		}
	}
	// No uri asks for the vehicle as its controller; a client allowlist is a
	// delegation's, so there is none to check.
	if r.AnyGrant && r.URI != "" {
		return errors.New("anyGrant finds the grant itself, so it takes no uri")
	}
	if r.URI != "" {
		if _, _, _, err := delegation.ParseURI(r.URI); err != nil {
			return fmt.Errorf("uri: %w", err)
		}
	}
	if !isDID(r.Caller) {
		return errors.New("caller must be a DID")
	}
	if r.Tag != "" {
		if err := r.validateTag(); err != nil {
			return err
		}
	} else if r.After != "" || r.Limit != 0 {
		return errPageWithoutTag
	} else if !vehicleDID.MatchString(r.Vehicle) || encodedSlash.MatchString(r.Vehicle) {
		return errors.New("vehicle must be a DID")
	}
	if len(r.Abilities) == 0 {
		return errors.New("abilities must not be empty")
	}
	if slices.Contains(r.Abilities, "") {
		return errors.New("abilities must not contain an empty string")
	}
	if r.At != nil {
		return errors.New("at is not accepted: evaluation is at the host clock")
	}
	return nil
}

// own copies the strings out of Fiber's request buffer, since they end up in
// log lines and error messages after the handler returns.
func (r *AuthorizeRequest) own() {
	r.URI, r.Caller, r.ClientID, r.Vehicle = strings.Clone(r.URI), strings.Clone(r.Caller), strings.Clone(r.ClientID), strings.Clone(r.Vehicle)
	r.Tag, r.After = strings.Clone(r.Tag), strings.Clone(r.After)
	for i := range r.Abilities {
		r.Abilities[i] = strings.Clone(r.Abilities[i])
	}
}

// codeOf names an evaluation refusal.
func codeOf(err error) string {
	for _, rc := range refusalCodes {
		if errors.Is(err, rc.err) {
			return rc.code
		}
	}
	return CodeDenied
}

// refuse maps an evaluation error to a response: 404 for a record that is not
// here, 500 when the host could not read what it needed, and otherwise 403
// with a code the issuer can act on. It writes its lines to log. A 404 has one
// only when a registered node asked: a node looking for grants that are not its
// users' would mostly get these.
//
// A hard delete is answered with ErrDeleted's own text and nothing more. The
// evaluator's error names the controller who deleted the vehicle, often a
// person, and the issuer passes a refusal on to whoever asked; that detail is
// the host's log line, never the refused party's to read.
func (s *Server) refuse(c *fiber.Ctx, log zerolog.Logger, uri string, err error) error {
	switch {
	case store.IsNotFound(err):
		if callerNode(c) != "" {
			log.Info().Str("uri", logName(uri)).Str("path", logText(c.Path())).Str("code", "not_found").Msg("evaluation refused")
		}
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": err.Error(), "code": "not_found"})
	case store.IsBusy(err):
		return s.busy(c, err)
	case errors.Is(err, ErrResolve):
		log.Error().Str("error", logErr(err)).Str("uri", logName(uri)).Msg("evaluation: resolver failed")
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	body := fiber.Map{"error": err.Error(), "code": codeOf(err)}
	line := log.Info().Str("uri", logName(uri)).Str("path", logText(c.Path()))
	if errors.Is(err, delegation.ErrDeleted) {
		body["error"] = delegation.ErrDeleted.Error()
		line = line.Str("detail", logErr(err))
	}
	var hold *delegation.ExclusiveHoldError
	if errors.As(err, &hold) {
		body["suspended"] = hold.Suspended
	}
	line.Str("code", body["code"].(string)).Msg("evaluation refused")
	return c.Status(fiber.StatusForbidden).JSON(body)
}

// partyBody is the JSON shape of a party over HTTP.
type partyBody struct {
	Kind     string `json:"kind"`
	Operator bool   `json:"operator"`
}

func (s *Server) getParty(c *fiber.Ctx) error {
	did := strings.Clone(c.Params("did"))
	p, err := s.repo.Store.GetParty(c.Context(), did)
	if err != nil {
		return s.fail(c, err)
	}
	return c.JSON(p)
}

// setParty records DIMO's attestation of a DID's kind and operator status.
func (s *Server) setParty(c *fiber.Ctx) error {
	if !s.admins[caller(c)] {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "only a configured admin may set party attributes"})
	}
	did := strings.Clone(c.Params("did"))
	if !isDID(did) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "party must be a DID"})
	}
	var body partyBody
	if err := c.BodyParser(&body); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": fmt.Sprintf("invalid JSON: %v", err)})
	}
	if body.Kind != store.KindPerson && body.Kind != store.KindOrg {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "kind must be person or org"})
	}
	p := store.Party{DID: did, Kind: strings.Clone(body.Kind), Operator: body.Operator, SetAt: s.repo.now()}
	if err := s.repo.Store.SetParty(c.Context(), p); err != nil {
		return s.fail(c, err)
	}
	s.log.Info().Str("did", did).Str("kind", p.Kind).Bool("operator", p.Operator).Str("by", caller(c)).Msg("party set")
	return c.JSON(p)
}
