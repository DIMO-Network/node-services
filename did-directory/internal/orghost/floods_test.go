package orghost

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/worldtest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/control"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// flood is a host on which one car changed hands, asked with a limit of 20.
type flood struct {
	by     string // the member who writes, "" for the org
	t      *testing.T
	s      *Server
	prefix string
	car    string
	at     time.Time
	n      int
}

const floodLimit = 20

func newFlood(t *testing.T, st store.Store, controllers ...string) *flood {
	t.Helper()
	f := &flood{t: t, prefix: newOrgDID() + "-", at: day(9)}
	f.car = f.prefix + "car"
	state := &control.State{DID: f.car}
	repo := &Repository{Store: st, Signer: noKeys{}, Now: func() time.Time { return f.at }}
	f.s = &Server{repo: repo, resolver: &Resolver{Store: st, Control: worldtest.States{f.car: state}, Now: repo.now, most: floodLimit}, log: zerolog.Nop()}
	for i, who := range controllers {
		salt, err := control.NewSalt()
		require.NoError(t, err)
		o := control.Opening{Controller: f.prefix + who, Era: uint64(i), Salt: salt}
		commitment, err := control.Commit(o)
		require.NoError(t, err)
		f.put(who, delegation.CollectionVehicleControl, f.car, o)
		era := control.Era{Number: uint64(i), Commitment: commitment}
		if i > 0 {
			state.Eras[i-1].End, era.Start = tp(day(i)), tp(day(i))
		}
		state.Eras = append(state.Eras, era)
	}
	return f
}

func (f *flood) put(org, collection, key string, record any) string {
	f.t.Helper()
	st, did := f.s.repo.Store, f.prefix+org
	if err := st.CreateOrg(f.t.Context(), store.Org{DID: did, KeyEnc: []byte("sealed")}); err == nil {
		require.NoError(f.t, st.SetParty(f.t.Context(), store.Party{DID: did, Kind: store.KindOrg, Operator: true}))
	}
	data, ok := record.([]byte)
	if !ok {
		var err error
		data, err = json.Marshal(record)
		require.NoError(f.t, err)
	}
	head, err := st.Head(f.t.Context(), did)
	require.NoError(f.t, err)
	f.n++
	c := repo.Committed{Commit: repo.Commit{DID: did, Seq: head.Seq + 1, Prev: head.CID, Rev: fmt.Sprintf("%06d", f.n), Op: repo.OpCreate, Collection: collection, RKey: key, CommittedBy: f.by, CommittedAt: day(1), Record: data}}
	c.CID, err = c.Commit.CID()
	require.NoError(f.t, err)
	require.NoError(f.t, st.AppendAfter(f.t.Context(), head, c))
	return "at://" + did + "/" + collection + "/" + key
}

// grant is over the car by name unless rec says otherwise.
func (f *flood) grant(org, to, key string, rec delegation.Record) string {
	f.t.Helper()
	rec.Type, rec.From, rec.To, rec.CreatedAt = delegation.TypeDelegation, f.prefix+org, f.prefix+to, day(1)
	if rec.Covers == (delegation.Covers{}) {
		rec.Covers = delegation.Covers{Vehicle: f.car}
	}
	if rec.Redelegate.Mode == "" {
		rec.Redelegate = noRedelegation
	}
	return f.put(org, delegation.CollectionDelegation, key, policy(f.t, &rec))
}

func (f *flood) tagged(org, tag, key string) string {
	f.t.Helper()
	uri := "at://" + f.prefix + org + "/" + delegation.CollectionTag + "/" + tag
	f.put(org, delegation.CollectionTagMembership, key, delegation.MembershipRecord{Tag: uri, Vehicle: f.car, JoinedAt: day(0)})
	return uri
}

// says is "yes", the code of a refusal, or "error" for a limit that was reached.
func (f *flood) says(req AuthorizeRequest) string {
	f.t.Helper()
	req.Vehicle, req.Caller = f.car, f.prefix+req.Caller
	budget := requestBudget
	cov, _, err := f.s.answer(store.WithBudget(f.t.Context(), &budget), req, f.at)
	got := said(cov, err)
	switch {
	case err == nil:
		return "yes"
	case strings.Contains(got, store.ErrTooMany.Error()):
		return "error"
	case strings.HasPrefix(got, "failed"):
		f.t.Fatal(got)
	}
	return codeOf(err)
}

func (f *flood) any(who string, ability string) string {
	f.t.Helper()
	return f.says(AuthorizeRequest{AnyGrant: true, Caller: who, Abilities: []string{ability}})
}

func passesOn(depth int, exclusive bool) delegation.Redelegate {
	return delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: depth, Exclusive: exclusive}
}

// Somebody writes more than is looked at. Nobody gets past a hold that way, and
// nobody who has nothing to do with it is kept out.
func TestAuthorize_Floods(t *testing.T) {
	const unlock, read, write = "command:unlock", "telemetry:read", "telemetry:write"
	everything := []string{unlock, read, write}
	each := func(name string, f func(t *testing.T, st store.Store)) {
		t.Run(name, func(t *testing.T) {
			for store, st := range stores(t) {
				t.Run(store, func(t *testing.T) { f(t, st) })
			}
		})
	}

	// The first partner has the car in many tags; a renter of the second holds it
	// through a tag.
	each("tags", func(t *testing.T, st store.Store) {
		for _, c := range []struct {
			tags    int
			granted bool
			want    string
		}{{5, true, CodeExclusiveHold}, {3 * floodLimit, false, CodeExclusiveHold}, {3 * floodLimit, true, "error"}} {
			f := newFlood(t, st, "owner")
			first := f.grant("owner", "first", "first", delegation.Record{Abilities: everything, Redelegate: passesOn(3, true)})
			second := f.grant("owner", "second", "second", delegation.Record{Abilities: everything, Redelegate: passesOn(3, true)})
			f.grant("second", "renter", "hold", delegation.Record{Abilities: everything, Basis: []string{second}, Covers: delegation.Covers{Tag: f.tagged("second", "t", "m")}, Exclusive: []string{unlock}})
			for i := range c.tags {
				tag := f.tagged("first", fmt.Sprint("t", i), fmt.Sprint("m", i))
				if c.granted {
					f.grant("first", "x", fmt.Sprint("x", i), delegation.Record{Abilities: []string{read}, Covers: delegation.Covers{Tag: tag}})
				}
			}
			assert.Equal(t, c.want, f.says(AuthorizeRequest{Caller: "owner", Abilities: []string{unlock}}), "%+v", c)
			assert.Equal(t, c.want, f.says(AuthorizeRequest{URI: first, Caller: "first", Abilities: []string{unlock}}), "%+v", c)
			assert.Equal(t, "yes", f.says(AuthorizeRequest{Caller: "owner", Abilities: []string{read}}))
		}
	})

	// Grants under two bases, one of them two steps further down.
	each("found twice", func(t *testing.T, st store.Store) {
		for _, n := range []int{5, floodLimit - 4} {
			f := newFlood(t, st, "a-owner")
			toFirst := f.grant("a-owner", "b-first", "first", delegation.Record{Abilities: everything, Redelegate: passesOn(4, true)})
			toSecond := f.grant("a-owner", "d-second", "second", delegation.Record{Abilities: everything, Redelegate: passesOn(4, true)})
			toOther := f.grant("b-first", "c-other", "other", delegation.Record{Abilities: everything, Basis: []string{toFirst}, Redelegate: passesOn(3, true)})
			back := f.grant("c-other", "b-first", "back", delegation.Record{Abilities: everything, Basis: []string{toOther}, Redelegate: passesOn(2, true)})
			for i := range n {
				f.grant("b-first", "x", fmt.Sprint("x", i), delegation.Record{Abilities: everything, Basis: []string{toFirst, back}, Redelegate: passesOn(1, true)})
			}
			third := f.grant("d-second", "e-third", "third", delegation.Record{Abilities: everything, Basis: []string{toSecond}, Redelegate: passesOn(3, true)})
			fourth := f.grant("e-third", "f-fourth", "fourth", delegation.Record{Abilities: everything, Basis: []string{third}, Redelegate: passesOn(2, true)})
			f.grant("f-fourth", "renter", "hold", delegation.Record{Abilities: everything, Basis: []string{fourth}, Exclusive: []string{unlock}})
			want := map[int]string{5: CodeExclusiveHold, floodLimit - 4: "error"}[n]
			assert.Equal(t, want, f.says(AuthorizeRequest{Caller: "a-owner", Abilities: []string{unlock}}), n)
			assert.Equal(t, want, f.says(AuthorizeRequest{URI: "at://" + f.prefix + "b-first/" + delegation.CollectionDelegation + "/x0", Caller: "x", Abilities: []string{unlock}}), n)
		}
	})

	// One former controller, and one partner now, take no room from the others.
	each("others go on", func(t *testing.T, st store.Store) {
		f := newFlood(t, st, "first", "second", "owner")
		f.grant("first", "reader", "r", delegation.Record{Abilities: []string{read}})
		f.grant("owner", "relay", "relay", delegation.Record{Abilities: []string{write}})
		toPartner := f.grant("owner", "partner", "partner", delegation.Record{Abilities: []string{read}, Redelegate: passesOn(2, false)})
		toOther := f.grant("owner", "other", "other", delegation.Record{Abilities: everything, Redelegate: passesOn(2, false)})
		f.grant("other", "app", "app", delegation.Record{Abilities: []string{read, write}, Basis: []string{toOther}})
		for i := range floodLimit + 1 {
			f.grant("second", fmt.Sprint("s", i), fmt.Sprint("s", i), delegation.Record{Abilities: everything, Redelegate: passesOn(3, true)})
			f.grant("partner", fmt.Sprint("p", i), fmt.Sprint("p", i), delegation.Record{Abilities: []string{read}, Basis: []string{toPartner}, Redelegate: passesOn(1, false)})
		}
		for _, q := range [][3]string{{"relay", write, "yes"}, {"reader", read, "yes"}, {"app", read, "yes"}, {"app", write, "yes"}, {"owner", unlock, "yes"}, {"nobody", read, "error"}, {"p1", read, "error"}} {
			assert.Equal(t, q[2], f.any(q[0], q[1]), "%s, %s", q[0], q[1])
		}
		// One grant is suspended, and one of those not looked at might not be.
		f.grant("owner", "held", "held", delegation.Record{Abilities: []string{write}})
		f.grant("owner", "holder", "holder", delegation.Record{Abilities: []string{write}, Exclusive: []string{write}})
		assert.Equal(t, "error", f.any("held", write))
		assert.Equal(t, CodeExclusiveHold, f.says(AuthorizeRequest{URI: "at://" + f.prefix + "owner/" + delegation.CollectionDelegation + "/held", Caller: "held", Abilities: []string{write}}))

	})

	// Who may let others hold the unlock lets many. That is not about telemetry; and
	// a refusal is not said to be for a hold, or not to be, without having seen all.
	each("holds of something else", func(t *testing.T, st store.Store) {
		f := newFlood(t, st, "owner")
		f.grant("owner", "relay", "relay", delegation.Record{Abilities: []string{write}})
		both := f.grant("owner", "both", "both", delegation.Record{Abilities: []string{unlock}, AfterTransfer: delegation.Drop})
		to := f.grant("owner", "partner", "partner", delegation.Record{Abilities: []string{unlock}, Redelegate: passesOn(1, true)})
		for i := range floodLimit + 1 {
			f.grant("partner", fmt.Sprint("p", i), fmt.Sprint("p", i), delegation.Record{Abilities: []string{unlock}, Basis: []string{to}, Exclusive: []string{unlock}})
		}
		assert.Equal(t, "yes", f.any("relay", write))
		assert.Equal(t, "error", f.any("owner", unlock))
		assert.Equal(t, "error", f.says(AuthorizeRequest{URI: both, Caller: "both", Abilities: []string{write}}), "it was exclusive_hold")
	})
}

// One partner of the controller's writes much: records that are large, or one grant
// by a member whose roles are more than are read. That is felt by whom it lets, and
// neither by those whom the controller lets itself nor by another partner's.
func TestAuthorize_PartnerWritesMuch(t *testing.T) {
	const read, write = "telemetry:read", "telemetry:write"
	for name, st := range stores(t) {
		for _, c := range []struct {
			name string
			much func(f *flood, basis string)
		}{
			{"large records", func(f *flood, basis string) {
				for i := range 2 * requestBudget.Bytes / maxRecordBytes {
					f.grant("a-partner", "x", fmt.Sprint("x", i), delegation.Record{Abilities: []string{read}, Basis: []string{basis}, Redelegate: passesOn(1, false), Terms: strings.Repeat("x", maxRecordBytes-2<<10)})
				}
			}},
			{"roles", func(f *flood, basis string) {
				f.roles("a-partner", "clerk", requestBudget.Histories+1, 0)
				f.by = f.prefix + "clerk"
				for _, to := range []string{"relay", "app"} {
					f.grant("a-partner", to, "by-clerk-"+to, delegation.Record{Abilities: []string{read}, Basis: []string{basis}})
				}
				f.by = ""
			}},
		} {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				f := newFlood(t, st, "owner")
				f.s.resolver.most = 0
				f.grant("owner", "relay", "relay", delegation.Record{Abilities: []string{read, write}})
				toA := f.grant("owner", "a-partner", "a", delegation.Record{Abilities: []string{read}, Redelegate: passesOn(2, false)})
				toB := f.grant("owner", "b-partner", "b", delegation.Record{Abilities: []string{read, write}, Redelegate: passesOn(2, false)})
				f.roles("b-partner", "boss", 1, 0)
				f.grant("b-partner", "app", "app", delegation.Record{Abilities: []string{read, write}, Basis: []string{toB}})
				ask := func(when string) {
					t.Helper()
					for _, q := range [][2]string{{"relay", write}, {"relay", read}, {"app", write}, {"app", read}, {"owner", read}, {"boss", read}} {
						assert.Equal(t, "yes", f.any(q[0], q[1]), "%s: %s, %s", when, q[0], q[1])
					}
				}
				ask("before")
				c.much(f, toA)
				ask("after")
			})
		}
	}
}

// Up to the limit all of them count, for whoever has them.
func TestAuthorize_AsManyRolesAsAreRead(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "owner")
			f.grant("owner", "partner", "a", delegation.Record{Abilities: []string{"telemetry:read"}})
			f.roles("partner", "clerk", requestBudget.Histories-10, 0)
			assert.Equal(t, "yes", f.any("clerk", "telemetry:read"))
			assert.Equal(t, "not_covered", f.any("clerk", "telemetry:write"))
		})
	}
}

// lookups counts how often a store is asked for grants.
type lookups struct {
	store.Store
	n int
}

func (l *lookups) GrantsUnder(ctx context.Context, q store.GrantQuery) ([]store.Stored, error) {
	l.n++
	return l.Store.GrantsUnder(ctx, q)
}

// Who sold the car wrote as much as is looked at together, each to be passed on.
// Nobody with a grant from the controller now waits for that, and neither that nor
// what is written now makes one question many lookups. A former controller who
// wrote little is heard all the same, whichever of them comes first.
func TestAuthorize_FormerControllersFlood(t *testing.T) {
	const read, most = "telemetry:read", 8 * maxApart // so one each would be too many lookups
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "first", "second", "third", "owner")
			asked := &lookups{Store: st}
			f.s.resolver.Store, f.s.resolver.most = asked, most
			any := func(who string) (string, int) {
				asked.n = 0
				return f.any(who, read), asked.n
			}
			many := func(who string) {
				for i := range most {
					to := f.grant(who, who+"-x", fmt.Sprint("g", i), delegation.Record{Abilities: []string{read}, Redelegate: passesOn(3, false)})
					if i == 0 {
						f.grant(who+"-x", "z", "over", delegation.Record{Abilities: []string{read}, Basis: []string{to}})
					}
				}
			}
			f.grant("owner", "app", "app", delegation.Record{Abilities: []string{read}})
			for _, who := range []string{"first", "third"} {
				partner := f.grant(who, who+"-partner", "a-partner", delegation.Record{Abilities: []string{read}, Redelegate: passesOn(2, false)})
				f.grant(who+"-partner", who+"-reader", "r", delegation.Record{Abilities: []string{read}, Basis: []string{partner}})
			}
			said, before := any("app")
			require.Equal(t, "yes", said)

			many("second")
			said, n := any("app")
			assert.Equal(t, "yes", said)
			assert.LessOrEqual(t, n, before+1, "the controller's own grants come first")
			for _, who := range []string{"first-reader", "third-reader"} {
				said, _ = any(who)
				assert.Equal(t, "yes", said, who)
			}
			const steps = 5 // of a chain, at most
			said, n = any("nobody")
			assert.Equal(t, "error", said)
			assert.LessOrEqual(t, n, (maxApart+2)*steps)

			many("owner")
			said, _ = any("app")
			assert.Equal(t, "error", said, "over what is looked at even alone")
			said, n = any("nobody")
			assert.Equal(t, "error", said)
			assert.LessOrEqual(t, n, 2*(maxApart+2)*steps)
		})
	}
}
