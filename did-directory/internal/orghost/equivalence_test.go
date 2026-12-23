package orghost

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// world is a host full of random records: orgs that sell each other cars, grant,
// redelegate, tag, hire and hold exclusively, and strangers who claim to.
type world struct {
	dids, cars []string
	grants     []delegation.Record
	uris       []string
	states     map[string]*control.State
}

type worldWrite struct {
	at                      time.Time
	org, op, coll, rkey, by string
	record                  []byte
}

func randomWorld(t *testing.T, rng *rand.Rand, st store.Store) *world {
	t.Helper()
	base := newOrgDID()
	w := &world{states: map[string]*control.State{}, cars: []string{base + "-car0", base + "-car1"}}
	group := func(name string, n int) (out []string) {
		for i := range n {
			out = append(out, fmt.Sprintf("%s-%s%d", base, name, i))
		}
		return out
	}
	owners, partners, strangers, members := group("owner", 3), group("partner", 3), group("stranger", 2), group("member", 3)
	orgs := slices.Concat(owners, partners, strangers)
	w.dids = append(orgs, members...)
	pick := func(from []string) string { return from[rng.IntN(len(from))] }
	chance := func(percent int) bool { return rng.IntN(100) < percent }
	other := func(than string, from []string) string {
		for {
			if did := pick(from); did != than {
				return did
			}
		}
	}
	from := func() string { // whoever writes
		switch n := rng.IntN(10); {
		case n < 6:
			return pick(owners)
		case n < 9:
			return pick(partners)
		}
		return pick(strangers)
	}
	for _, o := range orgs {
		require.NoError(t, st.CreateOrg(t.Context(), store.Org{DID: o, KeyEnc: []byte("sealed")}))
		if !chance(20) {
			require.NoError(t, st.SetParty(t.Context(), store.Party{DID: o, Kind: []string{store.KindOrg, store.KindPerson}[rng.IntN(2)], Operator: chance(50)}))
		}
	}

	var writes []worldWrite
	add := func(d int, org, op, coll, rkey, by string, record any) {
		data, ok := record.([]byte)
		if !ok && record != nil {
			var err error
			data, err = json.Marshal(record)
			require.NoError(t, err)
		}
		writes = append(writes, worldWrite{day(d), org, op, coll, rkey, by, data})
	}

	// Who controls each car, and says so here.
	opened := map[string]bool{}
	open := func(d int, org, car string, era uint64) string {
		salt, err := control.NewSalt()
		require.NoError(t, err)
		o := control.Opening{Controller: org, Era: era, Salt: salt}
		c, err := control.Commit(o)
		require.NoError(t, err)
		if chance(10) {
			return c // its records are elsewhere
		}
		op := repo.OpCreate
		if opened[org+car] {
			op = repo.OpUpdate
		}
		opened[org+car] = true
		add(d, org, op, delegation.CollectionVehicleControl, car, "", o)
		return c
	}
	for _, car := range w.cars {
		state := &control.State{DID: car}
		starts := []int{1, 5, 9}[:1+rng.IntN(3)]
		for i, d := range starts {
			e := control.Era{Number: uint64(i), Commitment: open(d, pick(owners), car, uint64(i))}
			if i > 0 {
				e.Start = tp(day(d))
				state.Eras[i-1].End = tp(day(d))
			}
			state.Eras = append(state.Eras, e)
		}
		if chance(10) {
			state.Eras[len(starts)-1].End = tp(day(13))
			state.Deactivated, state.HardDeleted, state.HardDeletedFrom = true, true, state.Eras[len(starts)-1].Start
		}
		w.states[car] = state
		for _, s := range strangers {
			open(1+rng.IntN(9), s, car, uint64(rng.IntN(3)))
		}
	}

	tag := func(org string) string {
		return fmt.Sprintf("at://%s/%s/t%d", org, delegation.CollectionTag, rng.IntN(2))
	}
	for i := range 20 {
		org, d := from(), 1+rng.IntN(8)
		m := delegation.MembershipRecord{Tag: tag(org), Vehicle: pick(w.cars), JoinedAt: day(d)}
		if chance(15) {
			m.Tag = tag(from())
		}
		if chance(25) {
			m.LeftAt = tp(day(d + 1 + rng.IntN(6)))
		}
		key := fmt.Sprintf("m%d", i)
		add(d, org, repo.OpCreate, delegation.CollectionTagMembership, key, "", m)
		if chance(10) {
			add(d+1, org, repo.OpTombstone, delegation.CollectionTagMembership, key, "", nil)
		}
	}

	live := []string{"command:unlock", "command:lock", "telemetry:write"}
	some := func(from []string) (out []string) {
		for _, a := range from {
			if chance(65) {
				out = append(out, a)
			}
		}
		if len(out) == 0 {
			out = from[:1]
		}
		return out
	}
	data := func(rec *delegation.Record, org, rkey string) []byte {
		b, err := odrl.Marshal(rec, "at://"+org+"/"+rec.Type+"/"+rkey)
		require.NoError(t, err)
		return b
	}
	type given struct {
		d   int
		uri string
		rec delegation.Record
	}
	to := map[string][]given{}
	for i := range 40 {
		org, d := from(), 1+rng.IntN(12)
		rec := delegation.Record{
			Type: delegation.TypeDelegation, From: org, CreatedAt: day(d),
			Covers: delegation.Covers{Vehicle: pick(w.cars)}, Abilities: some(append([]string{"telemetry:read", "location:precise"}, live...)),
			Validity: delegation.Window{From: tp(day(d))}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone},
			AfterTransfer: []string{"", delegation.RetainHistory, delegation.Drop}[rng.IntN(3)],
		}
		if i%2 == 0 { // more often than not a car's own owner
			c := rng.IntN(2)
			for _, r := range writes {
				if r.coll == delegation.CollectionVehicleControl && r.rkey == w.cars[c] && slices.Contains(owners, r.org) {
					rec.From, rec.Covers.Vehicle = r.org, r.rkey
				}
			}
			org = rec.From
		}
		rec.To = other(org, w.dids)
		if chance(40) {
			rec.Covers = delegation.Covers{Tag: tag(org)}
			rec.AfterRemoval = []string{"", delegation.RetainHistory, delegation.Drop}[rng.IntN(3)]
		}
		if chance(50) {
			rec.Redelegate = delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: 1 + rng.IntN(4), Exclusive: chance(70)}
		}
		if chance(35) {
			for _, a := range rec.Abilities {
				if slices.Contains(live, a) && chance(80) {
					rec.Exclusive = append(rec.Exclusive, a)
				}
			}
		}
		if had := to[org]; len(had) > 0 && chance(60) {
			g := had[rng.IntN(len(had))]
			d = max(d, g.d)
			rec.Basis, rec.CreatedAt, rec.Validity.From = []string{g.uri}, day(d), tp(day(d))
			if chance(85) { // within what it was given
				rec.Covers, rec.AfterRemoval, rec.AfterTransfer = delegation.Covers{Inherit: true}, g.rec.AfterRemoval, g.rec.AfterTransfer
				rec.Abilities = some(g.rec.Abilities)
				rec.Exclusive = slices.DeleteFunc(rec.Exclusive, func(a string) bool { return !g.rec.Redelegate.Exclusive || !slices.Contains(rec.Abilities, a) })
				if g.rec.Covers.Vehicle != "" && chance(50) {
					rec.Covers = g.rec.Covers
				}
				rec.Redelegate = g.rec.Redelegate
				if rec.Redelegate.MaxDepth--; rec.Redelegate.MaxDepth < 1 {
					rec.Redelegate = delegation.Redelegate{Mode: delegation.RedelegateNone}
				}
			}
		}
		if chance(15) {
			rec.Validity.To = tp(day(d + 1 + rng.IntN(6)))
		}
		key := fmt.Sprintf("d%d", i)
		uri, by := "at://"+org+"/"+delegation.CollectionDelegation+"/"+key, ""
		if chance(20) {
			by = pick(members)
		}
		add(d, org, repo.OpCreate, delegation.CollectionDelegation, key, by, data(&rec, org, key))
		if chance(8) {
			moved := rec
			moved.To = other(org, w.dids)
			add(d+1, org, repo.OpUpdate, delegation.CollectionDelegation, key, by, data(&moved, org, key))
			rec = moved
		}
		if chance(8) {
			add(d+2, org, repo.OpTombstone, delegation.CollectionDelegation, key, "", nil)
		}
		if rec.Redelegate.Mode != delegation.RedelegateNone {
			to[rec.To] = append(to[rec.To], given{d, uri, rec})
		}
		w.grants, w.uris = append(w.grants, rec), append(w.uris, uri)
	}
	for i := range 20 {
		org, d := from(), 1+rng.IntN(6)
		rec := delegation.Record{
			Type: delegation.TypeRole, From: org, To: other(org, slices.Concat(members, members, orgs)), CreatedAt: day(d),
			Covers: delegation.Covers{Inherit: true}, Abilities: append(some(append([]string{"telemetry:read", "location:precise"}, live...)), "delegation:create"),
			Validity: delegation.Window{From: tp(day(d))}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone},
		}
		switch rng.IntN(6) {
		case 0:
			rec.Covers = delegation.Covers{Vehicle: pick(w.cars)}
		case 1:
			rec.Covers = delegation.Covers{Tag: tag(org)}
		}
		key := fmt.Sprintf("r%d", i)
		add(d, org, repo.OpCreate, delegation.CollectionRole, key, "", data(&rec, org, key))
		if chance(10) {
			add(d+2, org, repo.OpTombstone, delegation.CollectionRole, key, "", nil)
		}
	}
	for i := range 4 {
		d := 1 + rng.IntN(8)
		add(d, from(), repo.OpCreate, delegation.CollectionCustody, fmt.Sprintf("c%d", i), "",
			delegation.CustodyPeriod{Vehicle: pick(w.cars), Holder: pick(w.dids), From: day(d), Until: tp(day(d + 3))})
	}

	slices.SortStableFunc(writes, func(a, b worldWrite) int { return a.at.Compare(b.at) })
	for i, r := range writes {
		head, err := st.Head(t.Context(), r.org)
		require.NoError(t, err)
		c := repo.Committed{Commit: repo.Commit{
			DID: r.org, Seq: head.Seq + 1, Prev: head.CID, Rev: fmt.Sprintf("%08d", i), Op: r.op, Collection: r.coll, RKey: r.rkey,
			Record: r.record, CommittedBy: r.by, CommittedAt: r.at.Add(time.Duration(i) * time.Second), Sig: "sig",
		}}
		c.CID, err = c.Commit.CID()
		require.NoError(t, err)
		require.NoError(t, st.AppendAfter(t.Context(), head, c))
	}
	return w
}

// noKeys signs nothing, and names a key for every org.
type noKeys struct{ repo.Signer }

func (noKeys) PublicKey(_ context.Context, org string) (string, error) { return "key of " + org, nil }

// answers is what a host says about w: the whole answer to every question.
func (h *host) answers(w *world) map[string]string {
	h.t.Helper()
	h.repo.Signer = noKeys{}
	for car, state := range w.states {
		h.directory.set(car, state)
	}
	out := map[string]string{}
	ask := func(req AuthorizeRequest) {
		h.t.Helper()
		status, body := h.do(http.MethodPost, "/authorize", dauthDID, req)
		answer, err := json.Marshal(body)
		require.NoError(h.t, err)
		out[fmt.Sprintf("%s %+v", h.clock.Format(time.DateOnly), req)] = fmt.Sprintf("%d %s", status, answer)
	}
	// A proof bundles every exclusive claim that was looked at, so it had those of
	// strangers in it, and now has not. Its conclusion and all else are the same.
	prove := func(uri, car, as string) {
		h.t.Helper()
		status, p, refusal := h.proof(uri, car, as)
		answer, err := json.Marshal(refusal)
		if p != nil {
			answer, err = json.Marshal(map[string]any{"coverage": p.Coverage, "control": p.Control, "at": p.At, "delegation": p.Delegation})
		}
		require.NoError(h.t, err)
		out["proof "+h.clock.Format(time.DateOnly)+" "+uri+" "+car] = fmt.Sprintf("%d %s", status, answer)
	}
	wants := [][]string{{"telemetry:read"}, {"command:unlock"}, {"telemetry:write", "command:lock"}}
	for _, d := range []int{8, 14} {
		h.clock = day(d).Add(time.Hour)
		for _, car := range w.cars {
			for _, abilities := range wants {
				for _, caller := range w.dids {
					ask(AuthorizeRequest{Caller: caller, Vehicle: car, Abilities: abilities})
					ask(AuthorizeRequest{AnyGrant: true, Caller: caller, Vehicle: car, Abilities: abilities})
				}
				for i, uri := range w.uris {
					ask(AuthorizeRequest{URI: uri, Caller: w.grants[i].To, Vehicle: car, Abilities: abilities})
				}
			}
			for i, uri := range w.uris {
				prove(uri, car, w.grants[i].To)
			}
		}
	}
	return out
}

// same compares two hosts' answers, and counts them by kind.
func same(t *testing.T, want, got map[string]string, kinds map[string]int) {
	t.Helper()
	require.Len(t, got, len(want))
	for q, a := range want {
		if !assert.Equal(t, a, got[q], q) {
			continue
		}
		var body struct {
			Code      string   `json:"code"`
			Chain     []string `json:"chain"`
			Suspended []string `json:"suspended"`
		}
		require.NoError(t, json.Unmarshal([]byte(a[4:]), &body))
		kind := a[:4] + body.Code
		if strings.HasPrefix(q, "proof") {
			kind = "proof " + kind
		} else if body.Code == "" {
			kind = fmt.Sprintf("%schain of %d", a[:4], len(body.Chain))
			if len(body.Suspended) > 0 {
				kind += ", in part suspended"
			}
		}
		kinds[kind]++
	}
}

// everybody is a store that says everybody's records count, which is how a
// permission was looked up before anybody asked whose do.
type everybody struct {
	store.Store
	all []string
}

func (s *everybody) Controllers(context.Context, string, []string) ([]string, error) {
	return s.all, nil
}

func (s *everybody) Parties(context.Context, []string, string) ([]string, error) { return s.all, nil }

// Leaving strangers' records out changes no answer, granted or refused, nor its
// reason, coverage or chain.
func TestAuthorize_StrangersChangeNothing(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			seed, worlds, kinds := uint64(time.Now().UnixNano()), map[string]int{"memory": 3, "postgres": 1}[name], map[string]int{}
			t.Logf("seed %d", seed)
			rng := rand.New(rand.NewPCG(seed, 0))
			for range worlds {
				w := randomWorld(t, rng, st)
				same(t, newHost(t, &everybody{st, slices.Sorted(slices.Values(w.dids))}).answers(w), newHost(t, st).answers(w), kinds)
				if t.Failed() {
					return
				}
			}
			t.Logf("answers: %v", kinds)
			assert.Positive(t, kinds["200 chain of 1"])
		})
	}
}
