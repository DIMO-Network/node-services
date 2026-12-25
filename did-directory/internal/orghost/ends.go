package orghost

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gofiber/fiber/v2"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
)

// takesBack is whether the request, by who, only takes access back: a tombstone, a
// revocation of what a member wrote, or a record or an approval that gives less than
// the live one does (givesLess). Whether who may do it is not asked here.
func (s *Server) takesBack(c *fiber.Ctx, who string) (bool, error) {
	if c.Method() == fiber.MethodDelete {
		return true, nil
	}
	path := strings.Split(strings.Trim(strings.Clone(c.Path()), "/"), "/")
	if len(path) < 3 || !strings.EqualFold(path[0], "orgs") {
		return false, nil
	}
	org := path[1]
	switch {
	case c.Method() == fiber.MethodPut && len(path) == 4:
		by := who
		if who == org {
			by = ""
		}
		if record, err := s.repo.Prepare(org, path[2], path[3], c.Body(), by); err == nil {
			return s.givesLessThanLive(c, org, path[2], path[3], record)
		}
	case c.Method() == fiber.MethodPost && len(path) == 3 && strings.EqualFold(path[2], "revoke-authored-by"):
		var req revokeAuthoredByRequest
		return json.Unmarshal(c.Body(), &req) == nil && len(req.URIs) > 0, nil
	case c.Method() == fiber.MethodPost && len(path) == 5 && strings.EqualFold(path[2], "pending") && strings.EqualFold(path[4], "approve"):
		p, err := s.repo.Store.GetPending(c.Context(), org, path[3])
		if store.IsNotFound(err) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return s.givesLessThanLive(c, org, p.Collection, p.RKey, p.Record)
	}
	return false, nil
}

// givesLessThanLive is givesLess against what is live under the key now.
func (s *Server) givesLessThanLive(c *fiber.Ctx, org, collection, rkey string, record json.RawMessage) (bool, error) {
	cur, err := s.repo.Store.Current(c.Context(), org, collection, rkey)
	if store.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s/%s: %w", collection, rkey, err)
	}
	return cur.Live() && givesLess(collection, cur.Record, record), nil
}

// givesLess is whether record is the live one but for less access: an earlier end of
// a custody leg or a membership, or a grant or role that lasts less long, reaches
// less data or has fewer abilities. Such a write only takes access back.
func givesLess(collection string, live, record json.RawMessage) bool {
	switch collection {
	case delegation.CollectionCustody:
		var was, is delegation.CustodyPeriod
		if json.Unmarshal(live, &was) != nil || json.Unmarshal(record, &is) != nil {
			return false
		}
		return sooner(&was.Until, is.Until) && same(was, is)
	case delegation.CollectionTagMembership:
		var was, is delegation.MembershipRecord
		if json.Unmarshal(live, &was) != nil || json.Unmarshal(record, &is) != nil {
			return false
		}
		return sooner(&was.LeftAt, is.LeftAt) && same(was, is)
	case delegation.CollectionDelegation, delegation.CollectionRole:
		was, err := odrl.Decode(live)
		if err != nil {
			return false
		}
		is, err := odrl.Decode(record)
		if err != nil {
			return false
		}
		validity, data := sooner(&was.Validity.To, is.Validity.To), sooner(&was.DataWindow.To, is.DataWindow.To)
		since, fewer := later(&was.DataWindow.From, is.DataWindow.From), fewerAbilities(was, is)
		was.CreatedAt = is.CreatedAt
		return (validity || data || since || fewer) && same(was, is)
	default:
		return false
	}
}

// sooner is whether is comes before was, nil being never, and then makes was the same.
func sooner(was **time.Time, is *time.Time) bool {
	if is == nil || *was != nil && !is.Before(**was) {
		return false
	}
	*was = is
	return true
}

// later is whether is comes after was, nil being always, and then makes was the same.
func later(was **time.Time, is *time.Time) bool {
	if is == nil || *was != nil && !is.After(**was) {
		return false
	}
	*was = is
	return true
}

// fewerAbilities is whether is has some of was's abilities only, and then takes the
// others from was, wherever it names them.
func fewerAbilities(was, is *delegation.Record) bool {
	gone := func(a string) bool { return !slices.Contains(is.Abilities, a) }
	if !slices.ContainsFunc(was.Abilities, gone) {
		return false
	}
	was.Abilities = slices.DeleteFunc(was.Abilities, gone)
	was.Exclusive = slices.DeleteFunc(was.Exclusive, gone)
	// None left there would be no limit, so that is not less.
	if c := was.Constraints; c != nil && slices.ContainsFunc(c.Abilities, func(a string) bool { return !gone(a) }) {
		c.Abilities = slices.DeleteFunc(c.Abilities, gone)
	}
	return true
}

func same(a, b any) bool {
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}
	y, err := json.Marshal(b)
	return err == nil && bytes.Equal(x, y)
}

// isOver is whether record says that a custody leg or a membership has an end.
func isOver(collection string, record json.RawMessage) bool {
	var end struct{ Until, LeftAt *time.Time }
	switch collection {
	case delegation.CollectionCustody, delegation.CollectionTagMembership:
		return json.Unmarshal(record, &end) == nil && (end.Until != nil || end.LeftAt != nil)
	}
	return false
}
