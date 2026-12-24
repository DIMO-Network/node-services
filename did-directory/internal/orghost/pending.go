package orghost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/gofiber/fiber/v2"
)

// listPending returns the org's writes awaiting approval that the caller may
// see: those they could read once committed, and those they hold the
// authority to approve (checkApprover). Approving is still checked per write.
//
// The answer has those of as many as fit, maybe none, and when there are more, next
// is what ?after= takes for the rest.
func (s *Server) listPending(c *fiber.Ctx) error {
	org, _, _ := params(c)
	who := caller(c)
	r, err := s.reader(c.Context(), org, who)
	if err != nil {
		return s.fail(c, err)
	}
	after, err := pendingAfter(c)
	if err != nil {
		return s.fail(c, err)
	}
	pending, more, err := s.repo.Store.ListPending(c.Context(), org, after)
	if err != nil {
		return s.fail(c, err)
	}
	out := []store.Pending{}
	for i := range pending {
		p := &pending[i]
		uri := "at://" + org + "/" + p.Collection + "/" + p.RKey
		ok, err := r.canRead(c.Context(), uri, p.Collection, p.Record, p.CommittedBy)
		if err != nil {
			return s.fail(c, err)
		}
		if !ok {
			if ok, err = s.couldApprove(c.Context(), org, who, p); err != nil {
				return s.fail(c, err)
			}
		}
		if ok {
			out = append(out, *p)
		}
	}
	resp := fiber.Map{"pending": out}
	if more {
		last := pending[len(pending)-1]
		resp["more"], resp["next"] = true, strconv.FormatInt(last.CreatedAt.UnixNano(), 10)+"@"+last.ID
	}
	return c.JSON(resp)
}

// pendingAfter is the place that a page's next named.
func pendingAfter(c *fiber.Ctx) (store.PendingPlace, error) {
	after := strings.Clone(c.Query("after"))
	if after == "" {
		return store.PendingPlace{}, nil
	}
	at, id, _ := strings.Cut(after, "@")
	n, err := strconv.ParseInt(at, 10, 64)
	if err != nil {
		return store.PendingPlace{}, fmt.Errorf("%w: after is not what an answer's next said", ErrInvalid)
	}
	return store.PendingPlace{CreatedAt: time.Unix(0, n).UTC(), ID: id}, nil
}

// couldApprove reports whether member holds the authority an approver of p
// needs: the managing ability over a delegation's or role's scope, or
// tag:write over a membership's tag. The author-and-recipient exclusions are
// left to the approval itself.
func (s *Server) couldApprove(ctx context.Context, org, member string, p *store.Pending) (bool, error) {
	defer store.Unkept(ctx)()
	var scope delegation.Covers
	var need string
	switch p.Collection {
	case delegation.CollectionDelegation, delegation.CollectionRole:
		rec, err := odrl.Decode(p.Record)
		if err != nil {
			return false, err
		}
		scope, need = rec.Covers, delegation.ManageAbility(rec)
	case delegation.CollectionTagMembership:
		var m delegation.MembershipRecord
		if err := json.Unmarshal(p.Record, &m); err != nil {
			return false, err
		}
		scope, need = delegation.Covers{Tag: m.Tag}, delegation.AbilityTagWrite
	default:
		return false, nil
	}
	roles, err := s.evaluator().RolesCovering(ctx, org, member, scope, []string{need}, s.repo.now())
	return len(roles) > 0, err
}

// approve commits a pending write as approved by the caller (plan §3.2 step
// 4). The checks run again, now, with the approval carried: the author must
// still hold their authority, because the commit time is what evaluation
// checks it at, and the approver must hold the same authority and be neither
// the author nor the recipient.
//
// Who the caller is in the org is settled before the write is claimed. A
// pending write the caller could neither see nor approve (listPending's rule)
// is not found, exactly as one that does not exist, so its id tells a stranger
// nothing about what it covers; one the caller may see but may not approve
// (its author, its recipient, or a member without the authority) is refused.
// Neither is claimed, so a real approver never finds it missing.
func (s *Server) approve(c *fiber.Ctx) error {
	org, _, _ := params(c)
	id := strings.Clone(c.Params("id"))
	who := caller(c)
	p, err := s.repo.Store.GetPending(c.Context(), org, id)
	if err != nil {
		return s.fail(c, err)
	}
	r, err := s.reader(c.Context(), org, who)
	if errors.Is(err, ErrForbidden) {
		return s.fail(c, store.ErrNotFound)
	}
	if err != nil {
		return s.fail(c, err)
	}
	visible, err := r.canRead(c.Context(), "at://"+org+"/"+p.Collection+"/"+p.RKey, p.Collection, p.Record, p.CommittedBy)
	if err != nil {
		return s.fail(c, err)
	}
	authority := who == org
	if !authority {
		if authority, err = s.couldApprove(c.Context(), org, who, p); err != nil {
			return s.fail(c, err)
		}
	}
	if !visible && !authority {
		return s.fail(c, store.ErrNotFound)
	}
	// The author (the org, for its own write) and the recipient can never
	// approve: refuse them now, before the write is claimed. checkApprover
	// applies the same rules again at commit.
	author := p.CommittedBy
	if author == "" {
		author = org
	}
	if who == author {
		return s.fail(c, forbidden("the author cannot approve their own write"))
	}
	if p.Collection == delegation.CollectionDelegation || p.Collection == delegation.CollectionRole {
		rec, err := odrl.Decode(p.Record)
		if err != nil {
			return s.fail(c, err)
		}
		if rec.To != "" && who == rec.To {
			return s.fail(c, forbidden("the recipient cannot approve a write in their favour"))
		}
	}
	if !authority {
		return s.fail(c, forbidden("%s holds no authority to approve this write", who))
	}
	record, err := s.repo.Prepare(p.Org, p.Collection, p.RKey, p.Record, p.CommittedBy)
	if err != nil {
		return s.fail(c, err)
	}
	// Claim the pending write before committing it, so two approvers cannot
	// both commit it and a withdrawal cannot land between the check and the
	// commit. If the commit does not happen, the write goes back to waiting.
	if err := s.repo.Store.DeletePending(c.Context(), org, id); err != nil {
		return s.fail(c, err)
	}
	approver := who
	w := &write{org: p.Org, collection: p.Collection, rkey: p.RKey, record: record, committedBy: p.CommittedBy, approvedBy: approver}
	res, err := s.repo.Put(c.Context(), p.Org, p.Collection, p.RKey, record, p.CommittedBy, []string{approver}, func(ctx context.Context, _ *store.Stored) error {
		return s.checkWrite(ctx, w)
	})
	if err != nil {
		if rerr := s.repo.Store.AddPending(c.Context(), *p); rerr != nil {
			s.log.Error().Err(rerr).Str("pending", id).Msg("restoring a pending write after a failed approval")
		}
		return s.fail(c, err)
	}
	s.log.Info().Str("uri", res.URI).Str("op", res.Op).Str("by", p.CommittedBy).Str("approvedBy", approver).Msg("record committed with approval")
	status := fiber.StatusOK
	if res.Op == "create" {
		status = fiber.StatusCreated
	}
	return c.Status(status).JSON(res)
}

// withdraw drops a pending write. Its author may, and so may the org.
func (s *Server) withdraw(c *fiber.Ctx) error {
	org, _, _ := params(c)
	id := strings.Clone(c.Params("id"))
	p, err := s.repo.Store.GetPending(c.Context(), org, id)
	if err != nil {
		return s.fail(c, err)
	}
	if by := caller(c); by != org && by != p.CommittedBy {
		return s.fail(c, forbidden("only the author or the org may withdraw a pending write"))
	}
	if err := s.repo.Store.DeletePending(c.Context(), org, id); err != nil {
		return s.fail(c, err)
	}
	return c.JSON(fiber.Map{"withdrawn": id})
}

// revokeAuthoredByRequest is the body of POST /orgs/:org/revoke-authored-by
// (plan §3.5): the member and the time their key is suspected from, and, on
// the second call, the reviewed set to tombstone.
type revokeAuthoredByRequest struct {
	Member string `json:"member"`
	Since  string `json:"since"`
	// URIs is the reviewed set. Absent, the call only lists what the member
	// authored after since.
	URIs []string `json:"uris"`
	// After goes on with the list: the next of the answer before.
	After int64 `json:"after"`
}

// authored is the live record at uri in r's org if member committed its current
// version after since and r may read it, and nil otherwise.
func (s *Server) authored(ctx context.Context, r *reader, uri, member string, since time.Time) (*store.Stored, error) {
	org, collection, rkey, err := delegation.ParseURI(uri)
	if err != nil || org != r.org {
		return nil, nil //nolint:nilerr // it is no record of the org
	}
	st, err := s.repo.Get(ctx, org, collection, rkey)
	if store.IsNotFound(err) {
		return nil, nil
	}
	if err != nil || !st.Live() || st.CommittedBy != member || !st.CommittedAt.After(since) {
		return nil, err
	}
	if ok, err := r.canReadStored(ctx, st); !ok {
		return nil, err
	}
	return st, nil
}

// revokeAuthoredBy is the compromised-member procedure (spec §6.3): list every
// live record whose current version the member committed after since, and,
// when the caller sends the reviewed set back, tombstone it as one batch.
// Every tombstone in the batch is checked as a DELETE by the caller would be,
// all before any is written.
func (s *Server) revokeAuthoredBy(c *fiber.Ctx) error {
	org, _, _ := params(c)
	var req revokeAuthoredByRequest
	if err := c.BodyParser(&req); err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": fmt.Sprintf("invalid JSON: %v", err)})
	}
	req.Member = strings.Clone(req.Member)
	for i := range req.URIs {
		req.URIs[i] = strings.Clone(req.URIs[i])
	}
	if !isDID(req.Member) {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "member must be a DID"})
	}
	since, err := parseSince(req.Since)
	if err != nil {
		return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": err.Error()})
	}
	if req.URIs != nil {
		store.SetMemory(c.Context(), s.memory.revoke)
	}
	r, err := s.reader(c.Context(), org, caller(c))
	if err != nil {
		return s.fail(c, err)
	}
	who := caller(c)
	if req.URIs == nil {
		all, more, err := s.repo.Store.Authored(c.Context(), org, req.Member, since, req.After)
		if err != nil {
			return s.fail(c, err)
		}
		// The caller sees, and may send back, only what they could read.
		authored := []store.Stored{}
		for i := range all {
			ok, err := r.canReadStored(c.Context(), &all[i])
			if err != nil {
				return s.fail(c, err)
			}
			if ok {
				authored = append(authored, all[i])
			}
		}
		resp := fiber.Map{"records": authored}
		if more {
			resp["more"], resp["next"] = true, all[len(all)-1].Seq
		}
		return c.JSON(resp)
	}

	keys := make([]Key, 0, len(req.URIs))
	for _, uri := range req.URIs {
		st, err := s.authored(c.Context(), r, uri, req.Member, since)
		if err != nil {
			return s.fail(c, err)
		}
		if st == nil {
			return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": fmt.Sprintf("%s is not a live record %s authored after %s", uri, req.Member, req.Since)})
		}
		if err := s.checkTombstone(c.Context(), org, who, st); err != nil {
			return s.fail(c, fmt.Errorf("%s: %w", uri, err))
		}
		keys = append(keys, Key{Collection: st.Collection, RKey: st.RKey})
	}

	// One append: every tombstone commits or none does. Each is checked again
	// under the org's write lock, as a DELETE by the caller would be; one that
	// somebody else already tombstoned is skipped, since the outcome is the one
	// asked for.
	revoked, err := s.repo.DeleteAll(c.Context(), org, keys, committedBy(c, org), func(ctx context.Context, curs []*store.Stored) error {
		for _, cur := range curs {
			if err := s.checkTombstone(ctx, org, who, cur); err != nil {
				return fmt.Errorf("%s: %w", cur.URI, err)
			}
		}
		return nil
	})
	if err != nil {
		return s.fail(c, err)
	}
	s.log.Info().Str("org", org).Str("member", req.Member).Str("since", req.Since).Int("revoked", len(revoked)).Str("by", caller(c)).Msg("revoked records authored by member")
	return c.JSON(fiber.Map{"revoked": revoked})
}
