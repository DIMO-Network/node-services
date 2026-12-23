package orghost

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/gofiber/fiber/v2"
)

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
	// At is refused in v1: evaluation is at the host clock, and nobody is yet
	// allowed to ask about the past.
	At *time.Time `json:"at,omitempty"`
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
// to answer with.
type controlWitness struct {
	*Resolver
	states map[string]*control.State
	asked  []string
	cut    error
}

func (r *Resolver) witness() *controlWitness {
	return &controlWitness{Resolver: r, states: map[string]*control.State{}}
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

// Exclusives is the Resolver's, under the pinned state.
func (w *controlWitness) Exclusives(ctx context.Context, vehicle string, at time.Time) ([]delegation.ExclusiveHold, error) {
	state, err := w.ControlState(ctx, vehicle)
	if err != nil {
		return nil, err
	}
	sts, err := w.exclusives(ctx, state, vehicle, at, nil)
	if errors.Is(err, store.ErrTooMany) && len(w.asked) > 0 {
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

// authorize runs the evaluator for the issuer (plan §1 decision A). The caller
// is dauth, authenticated as one of the configured issuer DIDs; the principal
// being authorized is in the body, because dauth is the one that authenticated
// them.
func (s *Server) authorize(c *fiber.Ctx) error {
	if !s.issuers[caller(c)] {
		return c.Status(fiber.StatusForbidden).JSON(fiber.Map{"error": "only a configured issuer may call /authorize"})
	}
	var req AuthorizeRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": fmt.Sprintf("invalid JSON: %v", err)})
	}
	if err := req.validate(); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	req.own()

	at := s.repo.now()
	cov, witness, err := s.answer(c.Context(), req, at)
	if err != nil {
		return s.refuse(c, req.URI, err)
	}
	log := s.log.Info().Str("uri", req.URI).Str("caller", req.Caller).Str("vehicle", req.Vehicle).Strs("abilities", req.Abilities)
	if cov.RecoveryUsed {
		// The one operation that overrides somebody's custody (§12.2); the issuer
		// logs it too, but the host is where the record of it is kept.
		log = log.Bool("recoveryUsed", true)
	}
	log.Msg("authorized")
	return c.JSON(AuthorizeResponse{Coverage: cov, At: at, Era: eraAt(witness.states[req.Vehicle], at)})
}

// answer evaluates req, under the control state that the witness then has.
func (s *Server) answer(ctx context.Context, req AuthorizeRequest, at time.Time) (cov *delegation.Coverage, witness *controlWitness, err error) {
	witness = s.resolver.witness()
	witness.asked = req.Abilities
	ev := &delegation.Evaluator{Resolver: witness}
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
	return cov, witness, err
}

// authorizeController answers a request that names no delegation: the caller
// asks to use the vehicle as its controller, or as a member of an org that
// controls it (spec §7, the implicit root). The orgs it may act for are those
// that gave it a role on this host; the evaluator checks each role.
func (s *Server) authorizeController(ctx context.Context, ev *delegation.Evaluator, req AuthorizeRequest, at time.Time) (*delegation.Coverage, error) {
	live, former, err := s.controllers(ctx, ev, req.Vehicle, at)
	if err != nil {
		return nil, err
	}
	return s.asController(ctx, ev, req, append(live, former...), at)
}

// controllers is Resolver.controllers under the control state ev goes by.
func (s *Server) controllers(ctx context.Context, ev *delegation.Evaluator, vehicle string, at time.Time) (live, former []string, err error) {
	state, err := ev.Resolver.ControlState(ctx, vehicle)
	if err != nil {
		return nil, nil, err
	}
	return s.resolver.controllers(ctx, state, vehicle, at)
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

// grantsTo returns the delegations to caller, or to an org it acts for, that a
// chain over the vehicle from its controllers leads to: the caller's own first,
// then by org. all is false when there were too many to look at every one: then
// it is what was found at each party that a controller let pass grants on, looked
// at alone, so that one of them who wrote too many takes no room from the others.
//
// A former controller's lead to nothing but the history of its time, so they are
// looked at only when some of that is asked for, or a hard delete may be the
// answer, and separately.
func (s *Server) grantsTo(ctx context.Context, state *control.State, req AuthorizeRequest, live, former []string, at time.Time) (grants []store.Stored, all bool, err error) {
	q := search{vehicle: req.Vehicle, member: req.Caller, at: at}
	grants, all, err = s.resolver.shared(ctx, q, live)
	if err != nil {
		return nil, false, err
	}
	if state.HardDeleted || slices.ContainsFunc(req.Abilities, func(a string) bool { return delegation.ClassOf(a) == delegation.Historical }) {
		more, complete, err := s.resolver.shared(ctx, q, former)
		if err != nil {
			return nil, false, err
		}
		grants, all = append(grants, more...), all && complete
	}
	to := map[string]string{} // by URI
	var orgs []string
	for _, g := range grants {
		to[g.URI] = assignee(g)
		if a := to[g.URI]; a != req.Caller && !slices.Contains(orgs, a) {
			orgs = append(orgs, a)
		}
	}
	if orgs, err = s.repo.Store.ActingFor(ctx, req.Caller, orgs); err != nil {
		return nil, false, resolveErr(err)
	}
	grants = slices.DeleteFunc(grants, func(g store.Stored) bool { return to[g.URI] != req.Caller && !slices.Contains(orgs, to[g.URI]) })
	slices.SortStableFunc(grants, func(a, b store.Stored) int {
		x, y := to[a.URI], to[b.URI]
		switch {
		case x == y:
		case x == req.Caller:
			return -1
		case y == req.Caller:
			return 1
		}
		orgOf := func(uri string) string { org, _, _, _ := delegation.ParseURI(uri); return org }
		return cmp.Or(strings.Compare(x, y), strings.Compare(orgOf(a.URI), orgOf(b.URI)), cmp.Compare(a.Seq, b.Seq))
	})
	return slices.CompactFunc(grants, func(a, b store.Stored) bool { return a.URI == b.URI }), all, nil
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

// authorizeAny answers an AnyGrant request: the controller root first, then
// every delegation to the caller, or to an org it acts for, that a chain from the
// vehicle's controllers leads to (grantsTo), until one covers the vehicle with
// every ability asked for. The coverage's chain says which one did.
//
// When none does, the refusal is the one that says the most about the vehicle
// rather than about any one grant: somebody holding it exclusively, then its
// hard delete (deleted, which reaches the caller only through a root in the
// deleted era), and otherwise not_covered. A caller with many grants would
// learn nothing from hearing that one of them, picked by order, was revoked. When
// not every grant could be looked at, one of the others may cover, so that is an
// error and no refusal.
func (s *Server) authorizeAny(ctx context.Context, ev *delegation.Evaluator, req AuthorizeRequest, at time.Time) (*delegation.Coverage, error) {
	state, err := ev.Resolver.ControlState(ctx, req.Vehicle)
	if err != nil {
		return nil, err
	}
	live, former, err := s.resolver.controllers(ctx, state, req.Vehicle, at)
	if err != nil {
		return nil, err
	}
	var hold, deleted error
	cov, err := s.asController(ctx, ev, req, append(live, former...), at)
	switch {
	case err == nil:
		return cov, nil
	case errors.Is(err, delegation.ErrExclusiveHold):
		hold = err
	case errors.Is(err, delegation.ErrDeleted):
		// A grant from an earlier era's controller may still cover.
		deleted = err
	case !errors.Is(err, delegation.ErrNotCovered):
		return nil, err
	}
	grants, all, err := s.grantsTo(ctx, state, req, live, former, at)
	if err != nil {
		return nil, err
	}
	for i := range grants {
		cov, err := ev.Authorize(ctx, grants[i].URI, req.Caller, req.ClientID, req.Vehicle, req.Abilities, at)
		switch {
		case err == nil:
			return cov, nil
		case errors.Is(err, ErrResolve):
			return nil, err
		case errors.Is(err, delegation.ErrExclusiveHold) && hold == nil:
			hold = err
		case errors.Is(err, delegation.ErrDeleted) && deleted == nil:
			deleted = err
		}
	}
	if !all {
		return nil, fmt.Errorf("%w: %w over %s, and none of those looked at covers it", ErrResolve, store.ErrTooMany, req.Vehicle)
	}
	if hold != nil {
		return nil, hold
	}
	if deleted != nil {
		return nil, deleted
	}
	return nil, delegation.ErrNotCovered
}

func (r *AuthorizeRequest) validate() error {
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
	if !isDID(r.Vehicle) {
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
// with a code the issuer can act on.
//
// A hard delete is answered with ErrDeleted's own text and nothing more. The
// evaluator's error names the controller who deleted the vehicle, often a
// person, and the issuer passes a refusal on to whoever asked; that detail is
// the host's log line, never the refused party's to read.
func (s *Server) refuse(c *fiber.Ctx, uri string, err error) error {
	switch {
	case store.IsNotFound(err):
		return c.Status(fiber.StatusNotFound).JSON(fiber.Map{"error": err.Error(), "code": "not_found"})
	case errors.Is(err, ErrResolve):
		s.log.Error().Err(err).Str("uri", uri).Msg("evaluation: resolver failed")
		return c.Status(fiber.StatusInternalServerError).JSON(fiber.Map{"error": "internal error"})
	}
	body := fiber.Map{"error": err.Error(), "code": codeOf(err)}
	log := s.log.Info().Str("uri", uri).Str("path", c.Path())
	if errors.Is(err, delegation.ErrDeleted) {
		body["error"] = delegation.ErrDeleted.Error()
		log = log.Str("detail", err.Error())
	}
	var hold *delegation.ExclusiveHoldError
	if errors.As(err, &hold) {
		body["suspended"] = hold.Suspended
	}
	log.Str("code", body["code"].(string)).Msg("evaluation refused")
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
