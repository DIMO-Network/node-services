package store

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
)

// MemoryStore implements Store in memory. It is the default when DATABASE_URL
// is unset, so it is a production code path: Fiber serves every request in its
// own goroutine, and mu is what keeps concurrent appends from losing a sequence
// number.
type MemoryStore struct {
	mu      sync.RWMutex
	orgs    map[string]*memOrg
	parties map[string]Party
	pending map[string]Pending            // org + "/" + id
	issuers map[string]IssuerRegistration // by node id
}

type memOrg struct {
	org       Org
	published int64
	commits   []repo.Committed
	// heads maps collection/rkey to the index in commits of the last create or
	// update, and of the tombstone if any.
	heads map[string]memHead
}

type memHead struct {
	record    int
	tombstone int // -1 when live
}

// NewMemoryStore creates an empty in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{orgs: map[string]*memOrg{}, parties: map[string]Party{}, pending: map[string]Pending{},
		issuers: map[string]IssuerRegistration{}}
}

// Ping implements Store; memory is always there.
func (s *MemoryStore) Ping(context.Context) error { return nil }

func (s *MemoryStore) CreateOrg(_ context.Context, org Org) error {
	if err := org.checkKey(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	did := strings.Clone(org.DID)
	if _, ok := s.orgs[did]; ok {
		return ErrOrgExists
	}
	org.DID = did
	org.KeyEnc = slices.Clone(org.KeyEnc)
	if org.CreatedAt.IsZero() {
		org.CreatedAt = time.Now().UTC()
	}
	s.orgs[did] = &memOrg{org: org, heads: map[string]memHead{}}
	return nil
}

func (s *MemoryStore) CountOrgsSince(_ context.Context, since time.Time) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, o := range s.orgs {
		if o.org.CreatedAt.After(since) {
			n++
		}
	}
	return n, nil
}

func (s *MemoryStore) AnyKMSKeyRef(_ context.Context) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, o := range s.orgs {
		if o.org.KeyRef != "" {
			return o.org.KeyRef, nil
		}
	}
	return "", nil
}

func (s *MemoryStore) HasLocalOrgs(_ context.Context) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, o := range s.orgs {
		if len(o.org.KeyEnc) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func (s *MemoryStore) GetOrg(_ context.Context, did string) (*Org, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[did]
	if !ok {
		return nil, ErrNotFound
	}
	org := o.org
	org.KeyEnc = slices.Clone(org.KeyEnc)
	return &org, nil
}

func (s *MemoryStore) OrgDIDs(_ context.Context) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.orgs))
	for did := range s.orgs {
		out = append(out, did)
	}
	slices.Sort(out)
	return out, nil
}

func (s *MemoryStore) PublishedSeq(_ context.Context, org string) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return 0, ErrNotFound
	}
	return o.published, nil
}

func (s *MemoryStore) SetPublishedSeq(_ context.Context, org string, seq int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orgs[org]
	if !ok {
		return ErrNotFound
	}
	o.published = max(o.published, seq)
	return nil
}

func (s *MemoryStore) Head(_ context.Context, org string) (Head, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return Head{}, ErrNotFound
	}
	return o.head(), nil
}

func (o *memOrg) head() Head {
	if len(o.commits) == 0 {
		return Head{}
	}
	last := o.commits[len(o.commits)-1]
	return Head{Seq: last.Seq, CID: last.CID, Rev: last.Rev}
}

func (s *MemoryStore) AppendAfter(_ context.Context, expectedHead Head, commits ...repo.Committed) error {
	if len(commits) == 0 {
		return nil
	}
	// Handlers pass Fiber params, which alias a reused request buffer; the store
	// must own its copies.
	for i := range commits {
		commits[i] = cloneCommitted(commits[i])
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	o, ok := s.orgs[commits[0].DID]
	if !ok {
		return ErrNotFound
	}
	if o.head() != expectedHead {
		return ErrHeadChanged
	}
	if err := chained(expectedHead, commits); err != nil {
		return err
	}
	for _, c := range commits {
		idx := len(o.commits)
		o.commits = append(o.commits, c)
		key := c.Collection + "/" + c.RKey
		switch c.Op {
		case repo.OpTombstone:
			h := o.heads[key]
			h.tombstone = idx
			o.heads[key] = h
		default:
			o.heads[key] = memHead{record: idx, tombstone: -1}
		}
	}
	return nil
}

func (s *MemoryStore) Current(_ context.Context, org, collection, rkey string) (*Stored, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return nil, ErrNotFound
	}
	h, ok := o.heads[collection+"/"+rkey]
	if !ok {
		return nil, ErrNotFound
	}
	st := o.stored(h)
	return &st, nil
}

func (o *memOrg) stored(h memHead) Stored {
	c := o.commits[h.record]
	st := Stored{
		URI:         c.URI(),
		Collection:  c.Collection,
		RKey:        c.RKey,
		Record:      slices.Clone(c.Record),
		Seq:         c.Seq,
		CID:         c.CID,
		Rev:         c.Rev,
		CommittedBy: c.CommittedBy,
		ApprovedBy:  slices.Clone(c.ApprovedBy),
		CommittedAt: c.CommittedAt,
	}
	if h.tombstone >= 0 {
		t := o.commits[h.tombstone]
		st.Tombstone = &Tombstone{At: t.CommittedAt, By: t.CommittedBy, Seq: t.Seq, CID: t.CID}
	}
	return st
}

func (s *MemoryStore) List(_ context.Context, org, collection, afterRKey string, limit int) ([]Stored, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return nil, ErrNotFound
	}
	prefix := collection + "/"
	var keys []string
	for k, h := range o.heads {
		if h.tombstone >= 0 || !strings.HasPrefix(k, prefix) {
			continue
		}
		if rkey := strings.TrimPrefix(k, prefix); rkey > afterRKey {
			keys = append(keys, rkey)
		}
	}
	sort.Strings(keys)
	if limit > 0 && len(keys) > limit {
		keys = keys[:limit]
	}
	out := make([]Stored, 0, len(keys))
	for _, k := range keys {
		out = append(out, o.stored(o.heads[prefix+k]))
	}
	return out, nil
}

func (s *MemoryStore) Commits(_ context.Context, org string, afterSeq int64, limit int) ([]repo.Committed, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return nil, ErrNotFound
	}
	out := []repo.Committed{}
	for _, c := range o.commits {
		if c.Seq <= afterSeq {
			continue
		}
		out = append(out, cloneCommitted(c))
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *MemoryStore) KeyCommits(_ context.Context, org, collection, rkey string) ([]repo.Committed, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return nil, ErrNotFound
	}
	out := []repo.Committed{}
	for _, c := range o.commits {
		if c.Collection == collection && c.RKey == rkey {
			out = append(out, cloneCommitted(c))
		}
	}
	return out, nil
}

// each calls fn with the current state of every live record in collection
// whose parsed body is wanted, in seq order, across the given orgs.
func (o *memOrg) each(collection string, fn func(st Stored, rec map[string]any)) {
	o.every(collection, func(st Stored, rec map[string]any) {
		if st.Tombstone == nil {
			fn(st, rec)
		}
	})
}

// every is each with the tombstoned records.
func (o *memOrg) every(collection string, fn func(st Stored, rec map[string]any)) {
	prefix := collection + "/"
	var heads []memHead
	for k, h := range o.heads {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		heads = append(heads, h)
	}
	sort.Slice(heads, func(i, j int) bool { return heads[i].record < heads[j].record })
	for _, h := range heads {
		st := o.stored(h)
		var rec map[string]any
		if json.Unmarshal(st.Record, &rec) != nil {
			continue
		}
		fn(st, rec)
	}
}

// target is what a delegation policy's one permission covers: a vehicle DID or
// a tag URI.
func target(rec map[string]any) string {
	perms, _ := rec["permission"].([]any)
	if len(perms) == 0 {
		return ""
	}
	perm, _ := perms[0].(map[string]any)
	return field(perm, "target")
}

func field(rec map[string]any, path ...string) string {
	var cur any = rec
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur = m[p]
	}
	s, _ := cur.(string)
	return s
}

func parseTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}

// memberAt reports whether a membership record's interval contains at.
func memberAt(rec map[string]any, at time.Time) bool {
	return intervalContains(field(rec, "joinedAt"), field(rec, "leftAt"), at)
}

// intervalContains is whether [joined, left) holds at. A start that is not a
// time holds nothing; an end that is not one is none.
func intervalContains(joined, left string, at time.Time) bool {
	from, ok := parseTime(joined)
	if !ok || at.Before(from) {
		return false
	}
	to, ok := parseTime(left)
	return !ok || at.Before(to)
}

func (s *MemoryStore) Memberships(_ context.Context, org, tag, vehicle string) ([]Stored, error) {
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
	return out, nil
}

func (s *MemoryStore) TagSize(_ context.Context, org, tag string, at time.Time) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return 0, ErrNotFound
	}
	vehicles := map[string]bool{}
	o.each("network.dimo.org.tagMembership", func(_ Stored, rec map[string]any) {
		if field(rec, "tag") == tag && memberAt(rec, at) {
			vehicles[field(rec, "vehicle")] = true
		}
	})
	return len(vehicles), nil
}

func (s *MemoryStore) Custody(_ context.Context, org, vehicle, holder string) ([]Stored, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []Stored{}
	o, ok := s.orgs[org]
	if !ok {
		return out, nil
	}
	o.each("network.dimo.org.custody", func(st Stored, rec map[string]any) {
		if field(rec, "vehicle") == vehicle && field(rec, "holder") == holder {
			out = append(out, st)
		}
	})
	return out, nil
}

func (s *MemoryStore) Roles(_ context.Context, org, member string) ([]Stored, error) {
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
	return out, nil
}

func (s *MemoryStore) Assigned(_ context.Context, collection, assignee string) ([]Stored, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	orgs := make([]string, 0, len(s.orgs))
	for did := range s.orgs {
		orgs = append(orgs, did)
	}
	sort.Strings(orgs)
	prefix := collection + "/"
	out := []Stored{}
	for _, did := range orgs {
		o := s.orgs[did]
		var heads []memHead
		for k, h := range o.heads {
			if strings.HasPrefix(k, prefix) {
				heads = append(heads, h)
			}
		}
		sort.Slice(heads, func(i, j int) bool { return heads[i].record < heads[j].record })
		for _, h := range heads {
			st := o.stored(h)
			var rec map[string]any
			if json.Unmarshal(st.Record, &rec) == nil && field(rec, "assignee") == assignee {
				out = append(out, st)
			}
		}
	}
	return out, nil
}

func (s *MemoryStore) DelegationsOver(_ context.Context, org, over string) ([]Stored, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return nil, ErrNotFound
	}
	out := []Stored{}
	o.each("network.dimo.delegation", func(st Stored, rec map[string]any) {
		if target(rec) == over {
			out = append(out, st)
		}
	})
	return out, nil
}

func (s *MemoryStore) VehicleTags(_ context.Context, org, vehicle string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return nil, ErrNotFound
	}
	tags := []string{}
	o.each("network.dimo.org.tagMembership", func(_ Stored, rec map[string]any) {
		if field(rec, "vehicle") == vehicle && !slices.Contains(tags, field(rec, "tag")) {
			tags = append(tags, field(rec, "tag"))
		}
	})
	sort.Strings(tags)
	return tags, nil
}

func (s *MemoryStore) TagVehicles(_ context.Context, org, tag string) ([]string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return nil, ErrNotFound
	}
	vehicles := []string{}
	o.each("network.dimo.org.tagMembership", func(_ Stored, rec map[string]any) {
		if field(rec, "tag") == tag && !slices.Contains(vehicles, field(rec, "vehicle")) {
			vehicles = append(vehicles, field(rec, "vehicle"))
		}
	})
	sort.Strings(vehicles)
	return vehicles, nil
}

func (s *MemoryStore) DelegationsWithBasis(_ context.Context, uri string) ([]Stored, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	orgs := make([]string, 0, len(s.orgs))
	for did := range s.orgs {
		orgs = append(orgs, did)
	}
	sort.Strings(orgs)
	out := []Stored{}
	for _, did := range orgs {
		s.orgs[did].each("network.dimo.delegation", func(st Stored, rec map[string]any) {
			basis, _ := rec["dimo:basis"].([]any)
			if slices.Contains(basis, any(uri)) {
				out = append(out, st)
			}
		})
	}
	return out, nil
}

func (s *MemoryStore) Authored(_ context.Context, org, member string, since time.Time) ([]Stored, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orgs[org]
	if !ok {
		return nil, ErrNotFound
	}
	var heads []memHead
	for _, h := range o.heads {
		if h.tombstone < 0 {
			heads = append(heads, h)
		}
	}
	sort.Slice(heads, func(i, j int) bool { return heads[i].record < heads[j].record })
	out := []Stored{}
	for _, h := range heads {
		if st := o.stored(h); st.CommittedBy == member && st.CommittedAt.After(since) {
			out = append(out, st)
		}
	}
	return out, nil
}

func (s *MemoryStore) AddPending(_ context.Context, p Pending) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.orgs[p.Org]; !ok {
		return ErrNotFound
	}
	p.ID, p.Org = strings.Clone(p.ID), strings.Clone(p.Org)
	p.Collection, p.RKey = strings.Clone(p.Collection), strings.Clone(p.RKey)
	p.Record = slices.Clone(p.Record)
	p.CommittedBy = strings.Clone(p.CommittedBy)
	p.Reasons = slices.Clone(p.Reasons)
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now().UTC()
	}
	s.pending[p.Org+"/"+p.ID] = p
	return nil
}

func (s *MemoryStore) GetPending(_ context.Context, org, id string) (*Pending, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.pending[org+"/"+id]
	if !ok {
		return nil, ErrNotFound
	}
	p.Record = slices.Clone(p.Record)
	p.Reasons = slices.Clone(p.Reasons)
	return &p, nil
}

func (s *MemoryStore) ListPending(_ context.Context, org string) ([]Pending, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.orgs[org]; !ok {
		return nil, ErrNotFound
	}
	out := []Pending{}
	for _, p := range s.pending {
		if p.Org == org {
			p.Record = slices.Clone(p.Record)
			p.Reasons = slices.Clone(p.Reasons)
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (s *MemoryStore) DeletePending(_ context.Context, org, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.pending[org+"/"+id]; !ok {
		return ErrNotFound
	}
	delete(s.pending, org+"/"+id)
	return nil
}

func (s *MemoryStore) SetParty(_ context.Context, p Party) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p.DID = strings.Clone(p.DID)
	p.Kind = strings.Clone(p.Kind)
	if p.SetAt.IsZero() {
		p.SetAt = time.Now().UTC()
	}
	s.parties[p.DID] = p
	return nil
}

func (s *MemoryStore) GetParty(_ context.Context, did string) (*Party, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.parties[did]
	if !ok {
		return nil, ErrNotFound
	}
	return &p, nil
}

func (s *MemoryStore) Close() error { return nil }

func cloneCommitted(c repo.Committed) repo.Committed {
	c.DID = strings.Clone(c.DID)
	c.Prev = strings.Clone(c.Prev)
	c.Rev = strings.Clone(c.Rev)
	c.Op = strings.Clone(c.Op)
	c.Collection = strings.Clone(c.Collection)
	c.RKey = strings.Clone(c.RKey)
	c.Record = slices.Clone(c.Record)
	c.CommittedBy = strings.Clone(c.CommittedBy)
	c.ApprovedBy = slices.Clone(c.ApprovedBy)
	c.Sig = strings.Clone(c.Sig)
	c.CID = strings.Clone(c.CID)
	return c
}

// of returns the orgs that are here, once each and in order. s.mu is held.
func (s *MemoryStore) of(dids []string) []*memOrg {
	var out []*memOrg
	for _, d := range slices.Compact(slices.Sorted(slices.Values(dids))) {
		if o, ok := s.orgs[d]; ok {
			out = append(out, o)
		}
	}
	return out
}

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
func (s *MemoryStore) GrantsUnder(_ context.Context, q GrantQuery) ([]Stored, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	bases, orgs := map[Link]bool{}, []string{}
	for _, l := range q.Links {
		bases[l] = true
		orgs = append(orgs, l.Org)
	}
	out := []Stored{}
	for _, o := range s.of(orgs) {
		tags := o.tagsOf(q.Vehicle)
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
	return out[:min(len(out), q.Limit)], nil
}

// over is whether nothing can come of a delegation any more (GrantQuery).
func over(st Stored, rec map[string]any, org string, at time.Time) bool {
	if t := st.Tombstone; t != nil && !at.Before(t.At) {
		by := t.By
		if by == "" {
			by = org
		}
		from, to := by == field(rec, "assigner"), by == field(rec, "assignee")
		switch field(rec, "dimo:revocableBy") {
		case "to":
			return to
		case "either":
			return from || to
		default:
			return from
		}
	}
	perms, _ := rec["permission"].([]any)
	if len(perms) == 0 {
		return false
	}
	perm, _ := perms[0].(map[string]any)
	constraints, _ := perm["constraint"].([]any)
	return slices.ContainsFunc(constraints, func(c any) bool {
		m, _ := c.(map[string]any)
		end, ok := parseTime(field(m, "rightOperand"))
		return ok && field(m, "leftOperand") == odrl.LeftDateTime && field(m, "operator") == odrl.OpLTEQ && end.Before(at.Add(-24*time.Hour))
	})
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

// AssignedOver implements Store.
func (s *MemoryStore) AssignedOver(ctx context.Context, assignee, vehicle string) ([]Stored, error) {
	all, err := s.Assigned(ctx, "network.dimo.delegation", assignee)
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(st Stored) bool {
		var rec struct {
			Permission []struct {
				Target string `json:"target"`
			} `json:"permission"`
		}
		if json.Unmarshal(st.Record, &rec) != nil || len(rec.Permission) == 0 {
			return false
		}
		t := rec.Permission[0].Target
		return strings.HasPrefix(t, "did:") && t != vehicle
	}), nil
}
