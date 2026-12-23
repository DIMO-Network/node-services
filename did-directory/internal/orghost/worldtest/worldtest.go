// Package worldtest makes random hosts for tests that compare one way of answering
// with another.
package worldtest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"sort"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
)

// must is for what can only fail through a mistake in this package.
func must(err error) {
	if err != nil {
		panic(err)
	}
}

// Day is the start of the d-th day.
func Day(d int) time.Time { return time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC).AddDate(0, 0, d) }
func dp(d int) *time.Time { t := Day(d); return &t }

// States is a directory: the control state of each car.
type States map[string]*control.State

// Control implements orghost.ControlSource.
func (s States) Control(_ context.Context, car string) (*control.State, error) { return s[car], nil }

type write struct {
	d                       int
	org, op, coll, rkey, by string
	appr                    []string
	rec                     []byte
}

// Grant is a delegation as it was first written, on day d.
type Grant struct {
	URI string
	Rec delegation.Record
	d   int
}

// World is a host full of random records. Orgs sell each other cars, move them,
// revoke for a time, grant, redelegate to the limit and past it, tag, hire, hold
// exclusively, and take back. Members write for them, with authority and without.
// Strangers claim all of it.
type World struct {
	// All is every DID there is, Cars the cars, and States who controls them.
	All, Cars []string
	States    States
	Grants    []Grant

	r                  *rand.Rand
	own, par, str, mem []string
	writes             []write
	live               []Grant // may be passed on
	n                  int
}

func (w *World) p(pc int) bool          { return w.r.IntN(100) < pc }
func (w *World) pick(s []string) string { return s[w.r.IntN(len(s))] }
func (w *World) add(x write)            { w.writes = append(w.writes, x) }
func js(v any) []byte                   { b, err := json.Marshal(v); must(err); return b }
func (w *World) key(p string) string    { w.n++; return fmt.Sprintf("%s%d", p, w.n) }
func (w *World) tag(o string, i int) string {
	return fmt.Sprintf("at://%s/%s/t%d", o, delegation.CollectionTag, i)
}

var acts = []string{"command:unlock", "command:lock", "telemetry:write", "telemetry:read", "location:precise"}

func (w *World) some(from []string, pc int) (out []string) {
	for _, a := range from {
		if w.p(pc) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		out = []string{from[w.r.IntN(len(from))]}
	}
	return
}

// open writes an opening of org for car's era, with things that go wrong.
func (w *World) open(d int, org, car string, era uint64, written map[string]bool) string {
	salt, err := control.NewSalt()
	must(err)
	o := control.Opening{Controller: org, Era: era, Salt: salt}
	c, err := control.Commit(o)
	must(err)
	put := func(d int, o control.Opening) {
		op := repo.OpCreate
		if written[org+car] {
			op = repo.OpUpdate
		}
		written[org+car] = true
		w.add(write{d: d, org: org, op: op, coll: delegation.CollectionVehicleControl, rkey: car, rec: js(o)})
	}
	switch n := w.r.IntN(100); {
	case n < 6: // elsewhere
	case n < 10: // a newer version for the same era with another salt
		put(d, o)
		o.Salt, _ = control.NewSalt()
		put(d, o)
	case n < 14: // tombstoned: still opens
		put(d, o)
		w.add(write{d: d, org: org, op: repo.OpTombstone, coll: delegation.CollectionVehicleControl, rkey: car})
		written[org+car] = false
	default:
		put(d, o)
	}
	return c
}

func (w *World) member(d int, org, tag, car string, clean ...bool) {
	if len(clean) > 0 && clean[0] {
		w.add(write{d: d, org: org, op: repo.OpCreate, coll: delegation.CollectionTagMembership, rkey: w.key("m"), rec: js(delegation.MembershipRecord{Tag: tag, Vehicle: car, JoinedAt: Day(d)})})
		return
	}
	m := delegation.MembershipRecord{Tag: tag, Vehicle: car, JoinedAt: Day(d)}
	k := w.key("m")
	if w.p(20) {
		m.LeftAt = dp(d + 1 + w.r.IntN(8))
	}
	by := ""
	if w.p(20) {
		by = w.pick(w.mem)
	}
	w.add(write{d: d, org: org, op: repo.OpCreate, coll: delegation.CollectionTagMembership, rkey: k, by: by, rec: js(m)})
	switch {
	case w.p(10): // edited by somebody, perhaps without authority
		m.LeftAt = dp(d + 2)
		w.add(write{d: d + 1, org: org, op: repo.OpUpdate, coll: delegation.CollectionTagMembership, rkey: k, by: w.pick(w.mem), rec: js(m)})
	case w.p(6):
		w.add(write{d: d + 1, org: org, op: repo.OpTombstone, coll: delegation.CollectionTagMembership, rkey: k})
	}
}

func (w *World) grant(rec delegation.Record, d int, clean ...bool) Grant {
	p := func(pc int) bool { return len(clean) == 0 && w.p(pc) }
	k := w.key("d")
	uri := "at://" + rec.From + "/" + delegation.CollectionDelegation + "/" + k
	by, appr := "", []string(nil)
	if p(18) {
		by = w.pick(w.mem)
		if w.p(30) {
			appr = []string{w.pick(w.mem)}
		} else if w.p(20) {
			appr = []string{rec.From}
		}
	}
	rec.CreatedAt = Day(d)
	enc := func(r delegation.Record) []byte {
		b, _, err := odrl.Normalize(mustB(odrl.Marshal(&r, uri)), uri)
		must(err)
		return b
	}
	if p(6) { // it was something else at first
		was := rec
		was.Redelegate, was.Recovery, was.Exclusive = delegation.Redelegate{Mode: delegation.RedelegateNone}, false, nil
		w.add(write{d: d, org: rec.From, op: repo.OpCreate, coll: delegation.CollectionDelegation, rkey: k, rec: enc(was)})
		w.add(write{d: d, org: rec.From, op: repo.OpUpdate, coll: delegation.CollectionDelegation, rkey: k, by: by, appr: appr, rec: enc(rec)})
	} else {
		w.add(write{d: d, org: rec.From, op: repo.OpCreate, coll: delegation.CollectionDelegation, rkey: k, by: by, appr: appr, rec: enc(rec)})
	}
	switch {
	case p(5): // no longer redelegable, or to somebody else
		now := rec
		if w.p(50) {
			now.Redelegate = delegation.Redelegate{Mode: delegation.RedelegateNone}
		} else if t := w.pick(w.All); t != rec.From {
			now.To = t
		}
		w.add(write{d: d + 1, org: rec.From, op: repo.OpUpdate, coll: delegation.CollectionDelegation, rkey: k, rec: enc(now)})
	case p(8):
		by := []string{"", rec.To, w.pick(w.mem), w.pick(w.str)}[w.r.IntN(4)]
		w.add(write{d: d + w.r.IntN(6), org: rec.From, op: repo.OpTombstone, coll: delegation.CollectionDelegation, rkey: k, by: by})
	}
	n := Grant{uri, rec, d}
	w.Grants = append(w.Grants, n)
	if rec.Redelegate.Mode != delegation.RedelegateNone {
		w.live = append(w.live, n)
	}
	return n
}

func mustB(b []byte, err error) []byte { must(err); return b }

func (w *World) dress(rec *delegation.Record) {
	rec.RevocableBy = []string{"", "", delegation.RevocableByFrom, delegation.RevocableByTo, delegation.RevocableByEither}[w.r.IntN(5)]
	if w.p(15) {
		rec.AfterTransfer = delegation.Drop
	}
	if w.p(15) {
		rec.AfterRemoval = delegation.Drop
	}
	if w.p(8) {
		rec.NarrowToCustody = true
	}
	if w.p(4) {
		rec.ClientAllowlist = []string{"app"}
	}
}

func (w *World) root(from, car string, d int, clean bool) Grant {
	rec := delegation.Record{Type: delegation.TypeDelegation, From: from, Covers: delegation.Covers{Vehicle: car}, Abilities: w.some(acts, 80), Validity: delegation.Window{From: dp(d)}}
	if clean {
		rec.Abilities = slices.Clone(acts)
	}
	for rec.To == "" || rec.To == from {
		rec.To = w.pick(append(slices.Clone(w.par), w.pick(w.All)))
	}
	if w.p(40) {
		t := w.r.IntN(2)
		rec.Covers = delegation.Covers{Tag: w.tag(from, t)}
		if clean || w.p(75) {
			w.member(d, from, rec.Covers.Tag, car, clean)
		}
	}
	switch n := w.r.IntN(100); {
	case n < 65 || clean:
		rec.Redelegate = delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: 1 + w.r.IntN(7), Exclusive: clean || w.p(75)}
	case n < 80:
		rec.Redelegate = delegation.Redelegate{Mode: delegation.RedelegateAllowlist, Grantees: w.some(append(slices.Clone(w.par), w.mem...), 60), Exclusive: w.p(75)}
	default:
		rec.Redelegate = delegation.Redelegate{Mode: delegation.RedelegateNone}
	}
	if clean {
		rec.Redelegate.MaxDepth = 7
	} else {
		w.dress(&rec)
		if w.p(12) {
			rec.Validity.To = dp(d + 1 + w.r.IntN(12))
		}
	}
	if !clean && w.p(25) {
		rec.Exclusive = liveOf(w.some(rec.Abilities, 70))
	}
	if !clean && w.p(8) && len(liveOf(rec.Abilities)) > 0 {
		rec.Recovery = true
	}
	if clean {
		return w.grant(rec, d, true)
	}
	return w.grant(rec, d)
}

func liveOf(as []string) (out []string) {
	for _, a := range as {
		if delegation.ClassOf(a) == delegation.Live {
			out = append(out, a)
		}
	}
	return
}

func (w *World) child(g Grant, car string, clean bool) Grant {
	d := g.d + w.r.IntN(2)
	rec := delegation.Record{Type: delegation.TypeDelegation, From: g.Rec.To, Basis: []string{g.URI}, Validity: delegation.Window{From: dp(d), To: g.Rec.Validity.To}, ClientAllowlist: g.Rec.ClientAllowlist,
		Covers: delegation.Covers{Inherit: true}, Abilities: w.some(g.Rec.Abilities, 80)}
	if clean {
		rec.Abilities = slices.Clone(g.Rec.Abilities)
	}
	if rec.Validity.To != nil && !rec.Validity.From.Before(*rec.Validity.To) {
		rec.Validity = g.Rec.Validity
	}
	for rec.To == "" || rec.To == rec.From {
		rec.To = w.pick(append(slices.Clone(w.par), w.pick(w.All)))
	}
	switch n := w.r.IntN(100); {
	case n < 35:
		rec.Covers = delegation.Covers{Vehicle: car}
	case n < 60:
		rec.Covers = delegation.Covers{Tag: w.tag(rec.From, w.r.IntN(2))}
		if clean || w.p(80) {
			w.member(d, rec.From, rec.Covers.Tag, car, clean)
		}
	}
	pr := g.Rec.Redelegate
	switch {
	case pr.Mode == delegation.RedelegateAttenuated && pr.MaxDepth >= 2 && (clean || w.p(80)):
		rec.Redelegate = delegation.Redelegate{Mode: pr.Mode, MaxDepth: pr.MaxDepth - 1, Exclusive: pr.Exclusive && (clean || w.p(85))}
	case pr.Mode == delegation.RedelegateAllowlist && w.p(80):
		rec.Redelegate = pr
		if t := w.pick(pr.Grantees); t != rec.From {
			rec.To = t
		}
	default:
		rec.Redelegate = delegation.Redelegate{Mode: delegation.RedelegateNone}
	}
	if !clean && w.p(6) { // more than it may
		rec.Redelegate = delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: 4, Exclusive: true}
	}
	if !clean {
		w.dress(&rec)
	}
	if (pr.Exclusive && w.p(55)) || w.p(4) {
		rec.Exclusive = liveOf(rec.Abilities)
	}
	if w.p(8) && len(liveOf(rec.Abilities)) > 0 {
		rec.Recovery = true
	}
	if !clean && w.p(5) { // a second basis
		o := w.Grants[w.r.IntN(len(w.Grants))]
		rec.Basis = append(rec.Basis, o.URI)
	}
	if clean {
		return w.grant(rec, d, true)
	}
	return w.grant(rec, d)
}

// Build makes the world of seed, with DIDs that start with did:dimo: and name.
func Build(seed uint64, name string) *World {
	w := &World{r: rand.New(rand.NewPCG(seed, 7)), States: States{}}
	mk := func(n string, k int) (o []string) {
		for i := range k {
			o = append(o, fmt.Sprintf("did:dimo:%s-%s%d", name, n, i))
		}
		return
	}
	w.own, w.par, w.str, w.mem, w.Cars = mk("own", 4), mk("par", 6), mk("str", 2), mk("mem", 3), mk("car", 2)
	w.All = slices.Concat(w.own, w.par, w.str, w.mem)
	written := map[string]bool{}
	ctl := map[string][]string{}
	for _, car := range w.Cars {
		st := &control.State{DID: car}
		d := 0
		who := w.pick(w.own)
		st.Eras = []control.Era{{Number: 0, Commitment: w.open(0, who, car, 0, written)}}
		ctl[car] = []string{who}
		for range w.r.IntN(4) {
			d += 1 + w.r.IntN(5)
			cur := &st.Eras[len(st.Eras)-1]
			switch n := w.r.IntN(10); {
			case n < 6: // sale
				who = w.pick(w.own)
				cur.End = dp(d)
				st.Eras = append(st.Eras, control.Era{Number: cur.Number + 1, Start: dp(d), Commitment: w.open(d, who, car, cur.Number+1, written)})
			case n < 8: // move
				who = w.pick(w.own)
				cur.Commitment = w.open(d, who, car, cur.Number, written)
			default: // revoke since
				rv := control.Revocation{From: Day(max(0, d-2)), To: Day(d)}
				cur.Revocations = append(cur.Revocations, rv)
				cur.End = dp(d)
				st.Eras = append(st.Eras, control.Era{Number: cur.Number + 1, Start: dp(d), Commitment: w.open(d, who, car, cur.Number+1, written), Revocations: slices.Clone(cur.Revocations)})
			}
			ctl[car] = append(ctl[car], who)
		}
		if w.p(12) {
			l := &st.Eras[len(st.Eras)-1]
			l.End = dp(12)
			st.Deactivated = true
			if w.p(70) {
				st.HardDeleted = true
				if w.p(70) {
					st.HardDeletedFrom = l.Start
				}
			}
		}
		w.States[car] = st
		for _, s := range w.str {
			o := control.Opening{Controller: s, Era: uint64(w.r.IntN(len(st.Eras)))}
			o.Salt, _ = control.NewSalt()
			w.add(write{d: 0, org: s, op: repo.OpCreate, coll: delegation.CollectionVehicleControl, rkey: car, rec: js(o)})
		}
	}
	// Roles: most of the org's own, some a member wrote.
	for range 14 {
		org := w.pick(append(slices.Clone(w.own), w.pick(w.par), w.pick(w.par), w.pick(w.str)))
		rec := delegation.Record{Type: delegation.TypeRole, From: org, Covers: delegation.Covers{Inherit: true}, Abilities: append(w.some(acts, 85), w.some([]string{"delegation:create", "tag:write", "org:members"}, 70)...),
			Validity: delegation.Window{}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}}
		for rec.To == "" || rec.To == org {
			rec.To = w.pick(append(slices.Clone(w.mem), w.pick(w.mem), w.pick(w.All)))
		}
		switch w.r.IntN(6) {
		case 0:
			rec.Covers = delegation.Covers{Vehicle: w.pick(w.Cars)}
		case 1:
			rec.Covers = delegation.Covers{Tag: w.tag(org, w.r.IntN(2))}
		}
		if w.p(20) {
			rec.Constraints = &delegation.RoleConstraints{MaxVehicles: 1, AllowRedelegation: w.p(50), AllowExclusive: w.p(50)}
		}
		k, d, by := w.key("r"), w.r.IntN(6), ""
		var appr []string
		if w.p(20) {
			by = w.pick(w.mem)
			appr = []string{w.pick(w.mem)}
		}
		uri := "at://" + org + "/" + delegation.CollectionRole + "/" + k
		w.add(write{d: d, org: org, op: repo.OpCreate, coll: delegation.CollectionRole, rkey: k, by: by, appr: appr, rec: mustB(odrl.Marshal(&rec, uri))})
		if w.p(12) {
			w.add(write{d: d + 1 + w.r.IntN(6), org: org, op: repo.OpTombstone, coll: delegation.CollectionRole, rkey: k})
		}
	}
	for _, car := range w.Cars {
		who := ctl[car][len(ctl[car])-1]
		if w.p(60) { // a straight chain to the limit and past it
			n := w.root(who, car, w.r.IntN(10), true)
			for range 3 + w.r.IntN(5) {
				if n.Rec.Redelegate.Mode == delegation.RedelegateNone {
					break
				}
				n = w.child(n, car, true)
			}
		}
		for range 5 {
			w.root(w.pick(append(ctl[car], who, who)), car, w.r.IntN(10), false)
		}
	}
	for range 24 {
		if len(w.live) == 0 {
			break
		}
		w.child(w.live[w.r.IntN(len(w.live))], w.pick(w.Cars), false)
	}
	for _, s := range w.str { // claims
		for range 5 {
			car := w.pick(w.Cars)
			rec := delegation.Record{Type: delegation.TypeDelegation, From: s, To: w.pick(slices.Concat(w.own, w.par, w.mem)), Covers: delegation.Covers{Vehicle: car}, Abilities: slices.Clone(acts),
				Exclusive: liveOf(acts), Redelegate: delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: 5, Exclusive: true}}
			if w.p(40) {
				rec.Covers = delegation.Covers{Tag: w.tag(s, 0)}
				w.member(1, s, rec.Covers.Tag, car)
			}
			if w.p(40) {
				rec.Basis = []string{w.Grants[w.r.IntN(len(w.Grants))].URI}
			}
			w.grant(rec, 1+w.r.IntN(8))
		}
	}
	for range 5 {
		c := delegation.CustodyPeriod{Vehicle: w.pick(w.Cars), Holder: w.pick(w.All), From: Day(w.r.IntN(8))}
		if w.p(60) {
			c.Until = dp(9 + w.r.IntN(4))
		}
		w.add(write{d: 9, org: w.pick(slices.Concat(w.own, w.par)), op: repo.OpCreate, coll: delegation.CollectionCustody, rkey: w.key("c"), rec: js(c)})
	}
	sort.SliceStable(w.writes, func(i, j int) bool { return w.writes[i].d < w.writes[j].d })
	return w
}

// Commits is every record of w as commits, in the order they were made.
func (w *World) Commits() []repo.Committed {
	heads := map[string]repo.Committed{}
	var out []repo.Committed
	exists := map[string]bool{}
	for i, x := range w.writes {
		k := x.org + x.coll + x.rkey
		if x.op == repo.OpTombstone && !exists[k] {
			continue
		}
		if x.op != repo.OpTombstone {
			exists[k] = true
		}
		h := heads[x.org]
		c := repo.Committed{Commit: repo.Commit{DID: x.org, Seq: h.Seq + 1, Prev: h.CID, Rev: fmt.Sprintf("%08d", i), Op: x.op, Collection: x.coll, RKey: x.rkey, Record: x.rec,
			CommittedBy: x.by, ApprovedBy: x.appr, CommittedAt: Day(x.d).Add(time.Duration(i) * time.Second), Sig: "sig"}}
		var err error
		c.CID, err = c.Commit.CID()
		must(err)
		heads[x.org] = c
		out = append(out, c)
	}
	return out
}

// Fill puts w's parties and records into each store alike. With turns, each record
// is written to one of them only: stores that share a database.
func (w *World) Fill(ctx context.Context, turns bool, stores ...store.Store) error {
	for i, did := range w.All {
		party := store.Party{DID: did, Kind: []string{store.KindOrg, store.KindPerson}[w.r.IntN(2)], Operator: w.p(60)}
		for _, st := range stores {
			if err := st.CreateOrg(ctx, store.Org{DID: did, KeyEnc: []byte("sealed")}); err != nil && !(turns && errors.Is(err, store.ErrOrgExists)) {
				return err
			}
			if i%7 != 3 { // the others are nobody the host knows
				if err := st.SetParty(ctx, party); err != nil {
					return err
				}
			}
		}
	}
	for i, c := range w.Commits() {
		for j, st := range stores {
			if turns && i%len(stores) != j {
				continue
			}
			head, err := st.Head(ctx, c.DID)
			if err != nil {
				return err
			}
			if err := st.AppendAfter(ctx, head, c); err != nil {
				return err
			}
		}
	}
	return nil
}
