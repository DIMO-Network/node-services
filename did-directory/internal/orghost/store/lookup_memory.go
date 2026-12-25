package store

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"

	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
)

// Controllers implements Store.
func (s *MemoryStore) Controllers(_ context.Context, vehicle string, commitments []string) (map[string]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]string{}
	for did, o := range s.orgs {
		for i := range o.commits {
			c := &o.commits[i]
			if c.Collection != collectionVehicleControl || c.RKey != vehicle {
				continue
			}
			if opened := openedCommitment(did, c.Record); opened != "" && slices.Contains(commitments, opened) {
				out[opened] = did
			}
		}
	}
	return out, nil
}

// ActingFor implements Store.
func (s *MemoryStore) ActingFor(_ context.Context, member string, orgs []string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.actingFor(member, orgs), nil
}

// actingFor is ActingFor with s.mu held.
func (s *MemoryStore) actingFor(member string, orgs []string) []string {
	out := []string{}
	for _, o := range s.of(orgs) {
		if slices.ContainsFunc(o.commits, func(c repo.Committed) bool {
			var rec map[string]any
			return c.Collection == collectionRole && json.Unmarshal(c.Record, &rec) == nil && field(rec, "assignee") == member
		}) {
			out = append(out, o.org.DID)
		}
	}
	return out
}

// tagsOf is the tags that any version of a live membership in o puts vehicle in.
// s.mu is held.
func (o *memOrg) tagsOf(vehicle string) map[string]bool {
	tags := map[string]bool{}
	for _, c := range o.commits {
		var rec map[string]any
		if h := o.heads[c.Collection+"/"+c.RKey]; c.Collection == "network.dimo.org.tagMembership" && h.tombstone < 0 &&
			json.Unmarshal(c.Record, &rec) == nil && field(rec, "vehicle") == vehicle {
			tags[field(rec, "tag")] = true
		}
	}
	return tags
}

// GrantsUnder implements Store.
func (s *MemoryStore) GrantsUnder(ctx context.Context, q GrantQuery) ([]Stored, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	bases, orgs := map[Link]bool{}, []string{}
	for _, l := range q.Links {
		bases[l] = true
		orgs = append(orgs, l.Org)
	}
	out, tagged := []Stored{}, []string{}
	for _, o := range s.of(orgs) {
		tags := o.tagsOf(q.Vehicle)
		for tag := range tags {
			if slices.ContainsFunc(o.commits, func(c repo.Committed) bool {
				var rec map[string]any
				return c.Collection == collectionDelegation && json.Unmarshal(c.Record, &rec) == nil && target(rec) == tag
			}) {
				tagged = append(tagged, tag)
			}
		}
		o.every(collectionDelegation, func(st Stored, rec map[string]any) {
			basis, _ := rec["dimo:basis"].([]any)
			linked := len(basis) == 0 && bases[Link{o.org.DID, ""}]
			for _, b := range basis {
				uri, _ := b.(string)
				linked = linked || uri != "" && bases[Link{o.org.DID, uri}]
			}
			t := target(rec)
			if !linked || (t != q.Vehicle && !tags[t] && (t != targetInherit || len(basis) == 0)) || over(st, rec, o.org.DID, q.At) {
				return
			}
			re, _ := rec["dimo:redelegate"].(map[string]any)
			mode := field(re, "mode")
			passable := mode != "" && mode != "none"
			if q.Member == "" {
				ex, _ := rec["dimo:exclusive"].([]any)
				lets, _ := re["exclusive"].(bool)
				if len(ex) == 0 && !(passable && lets) {
					return
				}
			} else if to := field(rec, "assignee"); !passable && to != q.Member && len(s.actingFor(q.Member, []string{to})) == 0 {
				return
			}
			out = append(out, st)
		})
	}
	if _, err := bounded(q.Limit, "tags", func(int) ([]string, error) { return tagged, nil }); err != nil {
		return nil, err
	}
	out, err := bounded(q.Limit, "grants", func(int) ([]Stored, error) { return out, nil })
	if err != nil {
		return nil, err
	}
	return spendAll(ctx, out)
}

// AssignedBy implements Store.
func (s *MemoryStore) AssignedBy(_ context.Context, assignee, vehicle, org string) ([]Stored, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []Stored{}
	for _, o := range s.of([]string{org}) {
		tags := o.tagsOf(vehicle)
		o.every(collectionDelegation, func(st Stored, rec map[string]any) {
			if t := target(rec); field(rec, "assignee") == assignee && (t == vehicle || t == targetInherit || tags[t]) {
				out = append(out, st)
			}
		})
	}
	return out, nil
}

func (s *MemoryStore) Memberships(ctx context.Context, org, tag, vehicle string) ([]Stored, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return nil, ErrNotFound
	}
	out := []Stored{}
	o.each("network.dimo.org.tagMembership", func(st Stored, rec map[string]any) {
		if field(rec, "tag") == tag && field(rec, "vehicle") == vehicle {
			out = append(out, st)
		}
	})
	return withHistory(ctx, func(limit int) ([]Stored, error) {
		out, err := bounded(limit, "memberships", func(int) ([]Stored, error) { return out, nil })
		if err != nil {
			return nil, err
		}
		return spendAll(ctx, out)
	})
}

func (s *MemoryStore) Roles(ctx context.Context, org, member string) ([]Stored, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return nil, ErrNotFound
	}
	prefix := "network.dimo.org.role/"
	var heads []memHead
	for k, h := range o.heads {
		if strings.HasPrefix(k, prefix) {
			heads = append(heads, h)
		}
	}
	sort.Slice(heads, func(i, j int) bool { return heads[i].record < heads[j].record })
	out := []Stored{}
	for _, h := range heads {
		st := o.stored(h)
		var rec map[string]any
		if json.Unmarshal(st.Record, &rec) == nil && field(rec, "assignee") == member {
			out = append(out, st)
		}
	}
	return withHistory(ctx, func(limit int) ([]Stored, error) {
		out, err := bounded(limit, "roles", func(int) ([]Stored, error) { return out, nil })
		if err != nil {
			return nil, err
		}
		return spendAll(ctx, out)
	})
}
