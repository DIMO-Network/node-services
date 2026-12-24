package orghost

import (
	"context"
	"fmt"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A caller may have a grant for now and another, wider one for a time that is over. What
// counts first is what they have for now.
func TestAuthorize_NowComesFirst(t *testing.T) {
	const read, location, unlock = "telemetry:read", "location:precise", "command:unlock"
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "first", "seller", "owner")
			f.s.resolver.most = 0
			chain := func(who string, anyGrant bool, abilities ...string) *delegation.Coverage {
				t.Helper()
				budget := requestBudget
				cov, _, err := f.s.answer(store.WithBudget(t.Context(), &budget), AuthorizeRequest{AnyGrant: anyGrant, Caller: f.prefix + who, Vehicle: f.car, Abilities: abilities}, f.at)
				require.NoError(t, err)
				return cov
			}
			forNow := func(cov *delegation.Coverage) bool { return cov.Historical[read].Contains(f.at) }

			// The car was sold, and the buyer gives the app less than the seller did.
			old := f.grant("seller", "app", "old", delegation.Record{Abilities: []string{read, location}})
			assert.Equal(t, old, chain("app", true, read, location).Chain[0], "nothing for now, so what there was")
			sold := f.grant("owner", "app", "new", delegation.Record{Abilities: []string{read}})
			for _, abilities := range [][]string{{read}, {read, location}, {read, location, unlock}} {
				cov := chain("app", true, abilities...)
				assert.Equal(t, sold, cov.Chain[0], abilities)
				assert.True(t, forNow(cov))
			}
			assert.Equal(t, old, chain("app", true, location).Chain[0], "of this there is nothing for now")

			// It left the fleet that another app reads, and is granted to that app by itself, or
			// by another tag. The fleet's grant is wider and comes first.
			joined, left := f.tagged("owner", "joined", "joined"), "at://"+f.prefix+"owner/"+delegation.CollectionTag+"/left"
			f.put("owner", delegation.CollectionTagMembership, "left", delegation.MembershipRecord{Tag: left, Vehicle: f.car, JoinedAt: day(0), LeftAt: tp(day(8))})
			for who, covers := range map[string]delegation.Covers{"direct": {Vehicle: f.car}, "tag": {Tag: joined}} {
				fleet := f.grant("owner", who, who+"-1", delegation.Record{Abilities: []string{read, location}, Covers: delegation.Covers{Tag: left}})
				assert.Equal(t, fleet, chain(who, true, read).Chain[0], who)
				now := f.grant("owner", who, who+"-2", delegation.Record{Abilities: []string{read}, Covers: covers})
				for _, abilities := range [][]string{{read}, {read, location}} {
					cov := chain(who, true, abilities...)
					assert.Equal(t, now, cov.Chain[0], who)
					assert.True(t, forNow(cov), who)
				}
			}

			// The seller has a role with whom they sold it to.
			for _, anyGrant := range []bool{true, false} {
				assert.Equal(t, delegation.ControlURI(f.prefix+"seller", f.car), chain("seller", anyGrant, read).Chain[0])
			}
			staff := roleRecord(f.prefix+"owner", f.prefix+"seller", delegation.Covers{Inherit: true}, read)
			f.put("owner", delegation.CollectionRole, "seller", policy(t, &staff))
			for _, anyGrant := range []bool{true, false} {
				cov := chain("seller", anyGrant, read)
				assert.Equal(t, delegation.ControlURI(f.prefix+"owner", f.car), cov.Chain[0])
				assert.True(t, forNow(cov))
			}
		})
	}
}

// What a former controller writes about somebody costs a question nothing that is answered
// for now, also when more is asked than the controller now gave.
func TestAuthorize_FormerControllersCostNothingNow(t *testing.T) {
	const read, location = "telemetry:read", "location:precise"
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "seller", "owner")
			f.s.resolver.most = 0
			grant := f.grant("owner", "app", "app", delegation.Record{Abilities: []string{read}})
			counted := &readCounter{Store: st}
			f.s.repo.Store, f.s.resolver.Store = counted, counted
			reads := func(abilities ...string) int {
				t.Helper()
				counted.histories, counted.searches, counted.records = 0, 0, 0
				budget := requestBudget
				cov, _, err := f.s.answer(store.WithBudget(context.Background(), &budget), AuthorizeRequest{AnyGrant: true, Caller: f.prefix + "app", Vehicle: f.car, Abilities: abilities}, f.at)
				require.NoError(t, err)
				assert.Equal(t, grant, cov.Chain[0])
				return counted.histories + counted.searches + counted.records
			}
			one, two := reads(read), reads(read, location)
			for i := range 50 {
				role := roleRecord(f.prefix+"seller", f.prefix+"app", delegation.Covers{Inherit: true}, read, location)
				f.put("seller", delegation.CollectionRole, fmt.Sprint("role", i), policy(t, &role))
				f.grant("seller", "app", fmt.Sprint("grant", i), delegation.Record{Abilities: []string{read, location}})
			}
			assert.Equal(t, one, reads(read))
			assert.Equal(t, two, reads(read, location))
		})
	}
}

// The next renter hears that somebody else has the car, and waits. When the host can't
// read that just now they hear that there is no answer, and never that they have no grant.
func TestAuthorize_TheReasonOrNoAnswer(t *testing.T) {
	const read, unlock = "telemetry:read", "command:unlock"
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "owner")
			f.s.resolver.most = 0
			booking := delegation.Record{Abilities: []string{read, unlock}, NarrowToCustody: true, Exclusive: []string{unlock}}
			uri := f.grant("owner", "next", "next", booking)
			booking.Validity.From = tp(day(3))
			f.grant("owner", "renter", "now", booking)
			for _, req := range []AuthorizeRequest{{AnyGrant: true}, {URI: uri}} {
				req.Caller, req.Vehicle, req.Abilities = f.prefix+"next", f.car, []string{read}
				got := map[string]int{}
				for n := range 60 {
					for _, memory := range []bool{true, false} {
						budget, pace := requestBudget, store.Pace{Statements: 1 << 30, Bytes: 1 << 30}
						if memory {
							budget.Memory = &store.Memory{All: int64(n) * 500, Large: 1 << 30, Each: 1 << 30}
						} else {
							pace.Statements = n
							pace.Turn = func() error { return resolveErr(store.ErrBusy) }
						}
						ctx := store.WithBudget(t.Context(), &budget)
						store.SetPace(ctx, &pace)
						_, _, err := f.s.answer(ctx, req, f.at)
						require.Error(t, err)
						if store.IsBusy(err) {
							got["busy"]++
						} else {
							got[codeOf(err)]++
						}
					}
				}
				assert.Len(t, got, 2, got)
				assert.Positive(t, got["busy"])
				assert.Positive(t, got[CodeExclusiveHold])
			}
		})
	}
}
