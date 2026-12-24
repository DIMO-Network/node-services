package orghost

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/gofiber/fiber/v2"
)

// HeldRole is one entry of GET /me/roles: a role the caller holds, and the
// org it is held in.
type HeldRole struct {
	Org string `json:"org"`
	store.Stored
}

// myRoles serves GET /me/roles: the roles the caller holds now, in every org
// on this host. Every other route starts from an org, and members are not
// listed in DID documents (spec §6.3), so without this a member has no way to
// learn which orgs to ask. Only roles the evaluator holds live are listed, in
// orgs that can have members, which a reader requires too.
//
// The answer has as many roles as fit, and when there are more, next is what
// ?after= takes for the rest. An org that gave the caller more than can be read is
// in unread instead: only its own answer to that is another.
func (s *Server) myRoles(c *fiber.Ctx) error {
	me := caller(c)
	after, err := placeAfter(c)
	if err != nil {
		return s.fail(c, err)
	}
	assigned, more, err := s.repo.Store.Assigned(c.Context(), delegation.CollectionRole, me, after)
	if err != nil {
		return s.fail(c, err)
	}
	at := s.repo.now()
	ev := s.evaluator()
	out, unread := []HeldRole{}, []string{}
	for i := 0; i < len(assigned); {
		org, _, _, err := delegation.ParseURI(assigned[i].URI)
		if err != nil {
			return s.fail(c, err)
		}
		j := i
		for j < len(assigned) && strings.HasPrefix(assigned[j].URI, "at://"+org+"/") {
			j++
		}
		inOrg := assigned[i:j]

		party, err := s.resolver.Party(c.Context(), org)
		if err != nil {
			return s.fail(c, err)
		}
		if !party.CanHaveMembers() {
			i = j
			continue
		}
		held, err := ev.HeldRoles(c.Context(), org, me, at)
		if errors.Is(err, store.ErrTooMany) {
			// What was read before it may have left it too little: it comes first on the
			// next page, and there it is too much by itself.
			if i > 0 {
				assigned, more = assigned[:i], true
				break
			}
			unread = append(unread, org)
			assigned, more = assigned[:j], more || j < len(assigned)
			break
		}
		if err != nil {
			return s.fail(c, err)
		}
		live := map[string]bool{}
		for k := range held {
			live[held[k].URI] = true
		}
		for k := range inOrg {
			if live[inOrg[k].URI] {
				out = append(out, HeldRole{Org: org, Stored: inOrg[k]})
			}
		}
		i = j
	}
	resp := fiber.Map{"at": at, "roles": out}
	if len(unread) > 0 {
		resp["unread"] = unread
	}
	if more {
		resp["next"] = placeOf(assigned[len(assigned)-1])
	}
	return c.JSON(resp)
}

// placeOf is the place of st in a list by org and seq, as next and ?after= have it.
func placeOf(st store.Stored) string {
	org, _, _, _ := delegation.ParseURI(st.URI)
	return strconv.FormatInt(st.Seq, 10) + "@" + org
}

func placeAfter(c *fiber.Ctx) (store.Place, error) {
	after := strings.Clone(c.Query("after"))
	if after == "" {
		return store.Place{}, nil
	}
	seq, org, _ := strings.Cut(after, "@")
	n, err := strconv.ParseInt(seq, 10, 64)
	if err != nil || !isDID(org) {
		return store.Place{}, fmt.Errorf("%w: after is not what an answer's next said", ErrInvalid)
	}
	return store.Place{Org: org, Seq: n}, nil
}

// Inbound is one entry of GET /me/delegations: a delegation addressed to the
// caller and, when a vehicle was asked about, what it gives over that vehicle
// now, with Refused saying why when it gives nothing.
type Inbound struct {
	store.Stored
	Coverage *delegation.Coverage `json:"coverage,omitempty"`
	Refused  string               `json:"refused,omitempty"`
}

// myDelegations serves GET /me/delegations[?vehicle=[&assigner=]]: the delegations, from
// every repository on this host, whose assignee is the caller. A delegation
// gives something only over a vehicle, so without ?vehicle= the records are
// listed as stored, tombstones included, since whether a tombstone counts is
// the evaluator's call. With it, those naming another vehicle are left out and
// each of the rest is resolved over that vehicle as /descendants does. With
// ?assigner= as well, only that party's are read, so whoever asks whether one
// party let them doesn't pay for what strangers wrote to them. Without it, the
// answer has as many as fit, and next is what ?after= takes for the rest; one that
// takes more than can be read to judge is refused as codeTooMuch. A coverage proof
// (GET .../proof) is still how a grantee shows a third party what it holds.
func (s *Server) myDelegations(c *fiber.Ctx) error {
	me := caller(c)
	vehicle := strings.Clone(c.Query("vehicle"))
	if vehicle != "" && !isDID(vehicle) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "vehicle must be a DID"})
	}
	assigner := strings.Clone(c.Query("assigner"))
	if assigner != "" && (vehicle == "" || !isDID(assigner)) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "assigner must be a DID, and needs a vehicle"})
	}
	after, err := placeAfter(c)
	if err != nil {
		return s.fail(c, err)
	}
	var assigned []store.Stored
	more := false
	switch {
	case vehicle == "":
		assigned, more, err = s.repo.Store.Assigned(c.Context(), delegation.CollectionDelegation, me, after)
	case assigner == "":
		assigned, more, err = s.repo.Store.AssignedOver(c.Context(), me, vehicle, after)
	default:
		assigned, err = s.repo.Store.AssignedBy(c.Context(), me, vehicle, assigner)
	}
	if err != nil {
		return s.fail(c, err)
	}
	at := s.repo.now()
	ev := s.evaluator()
	out := make([]Inbound, 0, len(assigned))
	done := func(looked []store.Stored, more bool) error {
		resp := fiber.Map{"at": at, "delegations": out}
		if vehicle != "" {
			resp["vehicle"] = vehicle
		}
		if more {
			resp["next"] = placeOf(looked[len(looked)-1])
		}
		return c.JSON(resp)
	}
	for i := range assigned {
		in := Inbound{Stored: assigned[i]}
		if vehicle != "" {
			cov, err := ev.Coverage(c.Context(), assigned[i].URI, vehicle, at)
			switch {
			case err == nil:
				in.Coverage = cov
			case errors.Is(err, store.ErrTooMany) && assigner == "":
				// As in myRoles: anybody may have written this one.
				if i > 0 {
					assigned, more = assigned[:i], true
				} else {
					in.Refused = codeTooMuch
					out = append(out, in)
					assigned, more = assigned[:1], more || len(assigned) > 1
				}
				return done(assigned, more)
			case errors.Is(err, ErrResolve):
				return s.fail(c, err)
			default:
				in.Refused = codeOf(err)
			}
		}
		out = append(out, in)
	}
	return done(assigned, more)
}
