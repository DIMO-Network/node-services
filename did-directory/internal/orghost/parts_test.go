package orghost

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
)

// more is a number of roles of 60 KiB each that no question can read.
const more = 160

// heavy has org give each of members more roles than a question reads.
func (f *flood) heavy(org string, members ...string) {
	f.t.Helper()
	for _, m := range members {
		f.roles(org, m, more, 60<<10)
	}
}

// What one party wrote is counted to that party. Whoever has a way of their own to the
// vehicle is answered, however much somebody else wrote about them, in whatever order
// they come: another grantee of the controller, a partner, the controller now, or one
// before.
func TestAuthorize_EachPartyByItself(t *testing.T) {
	const read, write = "telemetry:read", "telemetry:write"
	for name, st := range stores(t) {
		for _, c := range []struct {
			name string
			much func(f *flood)
		}{
			{"a grantee that comes first", func(f *flood) { f.heavy("a-org", "clerk") }},
			{"a grantee that comes last", func(f *flood) { f.heavy("z-org", "clerk") }},
			{"both", func(f *flood) { f.heavy("a-org", "clerk"); f.heavy("z-org", "clerk") }},
			{"the controller", func(f *flood) { f.heavy("owner", "clerk", "app", "direct", "reader", "staff", "nobody") }},
			{"the first controller", func(f *flood) { f.heavy("first", "clerk", "app", "direct", "reader", "staff", "nobody") }},
			{"a partner", func(f *flood) {
				basis := "at://" + f.prefix + "owner/" + delegation.CollectionDelegation + "/a-partner"
				for i := range more {
					f.grant("a-partner", "x", fmt.Sprint("x", i), delegation.Record{Abilities: []string{read, write}, Basis: []string{basis}, Redelegate: passesOn(1, false), Terms: strings.Repeat("x", 60<<10)})
				}
			}},
		} {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				f := newFlood(t, st, "first", "second", "owner")
				f.s.resolver.most = 0
				both := []string{read, write}
				for _, org := range []string{"a-org", "m-org", "z-org"} {
					f.grant("owner", org, "to-"+org, delegation.Record{Abilities: both})
				}
				f.roles("m-org", "clerk", 1, 0)
				f.grant("owner", "direct", "direct", delegation.Record{Abilities: both})
				f.grant("owner", "a-partner", "a-partner", delegation.Record{Abilities: both, Redelegate: passesOn(2, false)})
				toB := f.grant("owner", "b-partner", "b-partner", delegation.Record{Abilities: both, Redelegate: passesOn(2, false)})
				f.grant("b-partner", "app", "app", delegation.Record{Abilities: both, Basis: []string{toB}})
				f.grant("second", "reader", "reader", delegation.Record{Abilities: []string{read}})
				f.roles("second", "staff", 1, 0)
				ask := func(when string) {
					t.Helper()
					for _, who := range []string{"clerk", "direct", "app", "reader", "staff", "owner"} {
						assert.Equal(t, "yes", f.any(who, read), "%s: %s", when, who)
					}
					assert.Equal(t, "yes", f.says(AuthorizeRequest{Caller: "staff", Abilities: []string{read}}), "%s: with no grant", when)
					assert.Equal(t, "yes", f.says(AuthorizeRequest{URI: "at://" + f.prefix + "owner/" + delegation.CollectionDelegation + "/to-m-org", Caller: "clerk", Abilities: []string{read}}), "%s: by its uri", when)
				}
				ask("before")
				require.Equal(t, CodeNotCovered, f.any("nobody", read))
				c.much(f)
				ask("after")
				// Nobody is refused when not everything about them could be read.
				want := CodeNotCovered
				if c.name != "both" && !strings.HasPrefix(c.name, "a grantee") {
					want = "error"
				}
				assert.Equal(t, want, f.any("nobody", read))
			})
		}
	}
}

// Who waits for whom, where somebody has to: for the controller all that it lets, for
// whoever is under a grant all who are under the same one, and for those who may hold
// the vehicle's live abilities everybody who asks for one. The answer is an error then,
// and never no.
func TestAuthorize_WhoWaits(t *testing.T) {
	const read, unlock = "telemetry:read", "command:unlock"
	both := []string{read, unlock}
	for name, st := range stores(t) {
		for _, c := range []struct {
			name, org, basis string
			rec              delegation.Record
			waits            []string // "who ability"
		}{
			{"nobody", "", "", delegation.Record{}, nil},
			{"the controller", "owner", "", delegation.Record{Abilities: []string{read}, Redelegate: passesOn(1, false)}, []string{"direct " + read, "partner " + read, "sub " + read, "app " + read, "other " + read}},
			{"under a partner", "partner", "partner", delegation.Record{Abilities: []string{read}, Redelegate: passesOn(1, false)}, []string{"sub " + read, "app " + read}},
			{"further under the partner", "sub", "sub", delegation.Record{Abilities: []string{read}, Redelegate: passesOn(1, false)}, []string{"sub " + read, "app " + read}},
			{"who may hold", "holder", "holder", delegation.Record{Abilities: []string{unlock}, Exclusive: []string{unlock}}, []string{"owner " + unlock, "partner " + unlock}},
		} {
			t.Run(name+"/"+c.name, func(t *testing.T) {
				f := newFlood(t, st, "owner")
				f.s.resolver.most = 0
				uris := map[string]string{}
				uris["partner"] = f.grant("owner", "partner", "partner", delegation.Record{Abilities: both, Redelegate: passesOn(3, false)})
				uris["sub"] = f.grant("partner", "sub", "sub", delegation.Record{Abilities: both, Basis: []string{uris["partner"]}, Redelegate: passesOn(2, false)})
				uris["app"] = f.grant("partner", "app", "app", delegation.Record{Abilities: both, Basis: []string{uris["partner"]}})
				uris["direct"] = f.grant("owner", "direct", "direct", delegation.Record{Abilities: both})
				uris["holder"] = f.grant("owner", "holder", "holder", delegation.Record{Abilities: both, Redelegate: passesOn(1, true)})
				uris["to-other"] = f.grant("owner", "other-partner", "other-partner", delegation.Record{Abilities: both, Redelegate: passesOn(1, false)})
				uris["other"] = f.grant("other-partner", "other", "other", delegation.Record{Abilities: both, Basis: []string{uris["to-other"]}})
				if c.org != "" {
					rec := c.rec
					rec.Terms = strings.Repeat("x", 60<<10)
					if c.basis != "" {
						rec.Basis = []string{uris[c.basis]}
					}
					for i := range more {
						f.grant(c.org, fmt.Sprint("x", i), fmt.Sprint("x", i), rec)
					}
				}
				for _, who := range []string{"owner", "direct", "partner", "sub", "app", "other"} {
					for _, ability := range both {
						want := "yes"
						if slices.Contains(c.waits, who+" "+ability) || ability == unlock && slices.Contains(c.waits, who+" "+read) || c.org == "holder" && ability == unlock {
							want = "error"
						}
						assert.Equal(t, want, f.any(who, ability), "%s, %s", who, ability)
						if uri := uris[who]; uri != "" && c.org != "holder" {
							assert.Equal(t, "yes", f.says(AuthorizeRequest{URI: uri, Caller: who, Abilities: []string{ability}}), "%s, %s, by its uri", who, ability)
						}
					}
				}
			})
		}
	}
}

// The same over the API, with records as it takes them.
func TestAuthorize_AnotherGranteesRoles(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			owner := newOrgDID()
			car, first, second, clerk := carOf(owner), owner+"-a", owner+"-b", owner+"-clerk"
			h.fleet(owner)
			for _, org := range []string{first, second} {
				h.publish(org)
				status, body := h.do(http.MethodPost, "/orgs/"+org, org, nil)
				require.Equal(t, http.StatusCreated, status, body)
				h.putGrant(owner, owner, "to"+org[len(owner):], readGrant(owner, org, car, 1, noRedelegation))
			}
			h.clock = day(2)
			role := func(org string, pad int, abilities ...string) {
				rec := roleRecord(org, clerk, delegation.Covers{Inherit: true}, abilities...)
				rec.Terms = strings.Repeat("x", pad)
				h.grantRole(org, rec)
			}
			role(second, 0, "telemetry:read")
			ask := func() int {
				status, _ := h.do(http.MethodPost, authorizePath, dauthDID, AuthorizeRequest{AnyGrant: true, Caller: clerk, Vehicle: car, Abilities: []string{"telemetry:read"}})
				return status
			}
			require.Equal(t, http.StatusOK, ask())
			for range more {
				role(first, 60<<10, "org:read")
			}
			assert.Equal(t, http.StatusOK, ask())
		})
	}
}

// Either side of a grant may take it back, if it says so, and a member of either. What
// one side wrote about a member doesn't keep them from doing it for the other.
func TestTombstone_ForTheOtherSide(t *testing.T) {
	for name, st := range stores(t) {
		for _, side := range []string{"owner", "partner"} {
			t.Run(name+"/"+side, func(t *testing.T) {
				f := newFlood(t, st, "owner")
				uri := f.grant("owner", "partner", "g", delegation.Record{Abilities: []string{"telemetry:read"}, RevocableBy: delegation.RevocableByEither})
				_, collection, key, err := delegation.ParseURI(uri)
				require.NoError(t, err)
				cur, err := st.Current(t.Context(), f.prefix+"owner", collection, key)
				require.NoError(t, err)
				role := roleRecord(f.prefix+"partner", f.prefix+"clerk", delegation.Covers{Inherit: true}, delegation.AbilityDelegationCreate)
				other := "owner"
				if side == "owner" {
					other = "partner"
				}
				role.From = f.prefix + side
				f.put(side, delegation.CollectionRole, "clerk", policy(t, &role))
				f.heavy(other, "clerk")
				require.NoError(t, f.check(cur, "clerk"))
				err = f.check(cur, "nobody")
				assert.ErrorIs(t, err, ErrForbidden)
				f.heavy(other, "nobody")
				err = f.check(cur, "nobody")
				assert.NotErrorIs(t, err, ErrForbidden)
				assert.Error(t, err, "it isn't known that they may not")
			})
		}
	}
}

// check asks whether who may take cur of the owner's back, as one request.
func (f *flood) check(cur *store.Stored, who string) error {
	budget := requestBudget
	return f.s.checkTombstone(store.WithBudget(f.t.Context(), &budget), f.prefix+"owner", f.prefix+who, cur)
}

// Whoever has no role from somebody shares nothing with them: a member with almost as
// many roles as are read is answered as if there were nobody else.
func TestShare_OnlyWithWhomTheCallerHasARole(t *testing.T) {
	const read = "telemetry:read"
	n := requestBudget.Histories - 100
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "first", "second", "third", "owner")
			f.s.resolver.most = 0
			uri := f.grant("owner", "partner", "g", delegation.Record{Abilities: []string{read}, RevocableBy: delegation.RevocableByEither})
			_, collection, key, err := delegation.ParseURI(uri)
			require.NoError(t, err)
			cur, err := st.Current(t.Context(), f.prefix+"owner", collection, key)
			require.NoError(t, err)
			for org, c := range map[string]struct{ who, ability string }{
				"owner": {"clerk", delegation.AbilityDelegationCreate}, "partner": {"other-clerk", delegation.AbilityDelegationCreate},
				"first": {"staff", read}, "second": {"other-staff", read},
			} {
				f.roles(org, c.who, n-1, 0)
				role := roleRecord(f.prefix+org, f.prefix+c.who, delegation.Covers{Inherit: true}, c.ability)
				f.put(org, delegation.CollectionRole, "the-"+c.who, policy(t, &role))
			}
			assert.NoError(t, f.check(cur, "clerk"), "for the grantor")
			assert.NoError(t, f.check(cur, "other-clerk"), "for the recipient")
			for _, who := range []string{"staff", "other-staff"} {
				assert.Equal(t, "yes", f.any(who, read), who)
				assert.Equal(t, "yes", f.says(AuthorizeRequest{Caller: who, Abilities: []string{read}}), who)
			}
		})
	}
}

// Somebody has a grant whose history hasn't begun, and another has the vehicle: the
// refusal says so. However many may hold the vehicle, the refusal stays one, and what is
// read for its reason keeps nobody from a grant that is looked at after it.
func TestAuthorize_WhyThereIsNoHistory(t *testing.T) {
	const read, unlock = "telemetry:read", "command:unlock"
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "first", "owner")
			f.s.resolver.most = 0
			both := []string{read, unlock}
			booking := delegation.Record{Abilities: both, NarrowToCustody: true, Exclusive: []string{unlock}}
			waiting := f.grant("owner", "next", "a-next", booking)
			f.grant("owner", "both", "a-both", booking)
			f.grant("owner", "next", "b-next", booking) // looked at after the first
			f.grant("owner", "renter", "now", delegation.Record{Abilities: both, Exclusive: []string{unlock}, Validity: delegation.Window{From: tp(day(3))}})
			toHolder := f.grant("owner", "holder", "holder", delegation.Record{Abilities: both, Redelegate: passesOn(1, true)})
			ask := func(want string) {
				t.Helper()
				assert.Equal(t, want, f.any("next", read))
				assert.Equal(t, want, f.says(AuthorizeRequest{URI: waiting, Caller: "next", Abilities: []string{read}}))
			}
			ask(CodeExclusiveHold)
			f.grant("first", "both", "old", delegation.Record{Abilities: []string{read}})
			assert.Equal(t, "yes", f.any("both", read))
			for i := range more {
				f.grant("holder", fmt.Sprint("x", i), fmt.Sprint("x", i), delegation.Record{Abilities: []string{unlock}, Basis: []string{toHolder}, Exclusive: []string{unlock}, Terms: strings.Repeat("x", 60<<10)})
			}
			assert.Equal(t, "yes", f.any("both", read))
			ask(CodeNotCovered)
			assert.Equal(t, "error", f.any("next", unlock), "that is still for the holds to say")
		})
	}
}
