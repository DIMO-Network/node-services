package orghost

import (
	"net/http"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/proof"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// grantTo writes a grant of org's, approved by admin if it needs that, and
// returns its URI.
func (h *host) grantTo(from, to, key string, rec delegation.Record) string {
	h.t.Helper()
	rec.Type, rec.From, rec.To, rec.CreatedAt = delegation.TypeDelegation, from, to, h.clock
	if rec.Redelegate.Mode == "" {
		rec.Redelegate = noRedelegation
	}
	status, body := h.do(http.MethodPut, "/orgs/"+from+"/"+delegation.CollectionDelegation+"/"+key, from, rec)
	if status == http.StatusAccepted {
		status, body = h.do(http.MethodPost, "/orgs/"+from+"/pending/"+body["pending"].(string)+"/approve", admin, nil)
	}
	require.Contains(h.t, []int{http.StatusOK, http.StatusCreated}, status, body)
	return "at://" + from + "/" + delegation.CollectionDelegation + "/" + key
}

// "Nobody else, the controller included, may exercise them over that vehicle"
// (spec §5, exclusive), however the grant that holds them came by the vehicle: by
// name, or by inheriting what its basis covers.
func TestExclusiveHold_InheritedCover(t *testing.T) {
	const unlock = "command:unlock"
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			car, platform, driver, crew := carOf(org), org+"-platform", org+"-driver", org+"-crew"
			h.fleet(org)
			h.publish(platform)
			status, body := h.do(http.MethodPost, "/orgs/"+platform, platform, nil)
			require.Equal(t, http.StatusCreated, status, body)
			h.grantRole(platform, roleRecord(platform, admin, delegation.Covers{Inherit: true}, "org:admin", "org:members", "delegation:create"))
			pass := h.grantTo(org, platform, "pass", delegation.Record{Covers: delegation.Covers{Vehicle: car}, Abilities: []string{unlock},
				Redelegate: delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: 2, Exclusive: true}})
			toCrew := h.grantTo(org, crew, "crew", delegation.Record{Covers: delegation.Covers{Vehicle: car}, Abilities: []string{unlock}})
			other := h.grantTo(org, platform, "other", delegation.Record{Covers: delegation.Covers{Vehicle: car + "2"}, Abilities: []string{unlock},
				Redelegate: delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: 2, Exclusive: true}})

			// Somebody holds another car the same way: that is nothing to this one.
			h.grantTo(platform, driver, "elsewhere", delegation.Record{Covers: delegation.Covers{Inherit: true}, Basis: []string{other}, Abilities: []string{unlock}, Exclusive: []string{unlock}})
			for _, ask := range [][2]string{{"", org}, {toCrew, crew}} {
				status, body = h.authorize(day(6), ask[0], ask[1], car, unlock)
				require.Equal(t, http.StatusOK, status, body)
			}
			h.clock = day(1)
			hold := h.grantTo(platform, driver, "hold", delegation.Record{Covers: delegation.Covers{Inherit: true}, Basis: []string{pass}, Abilities: []string{unlock}, Exclusive: []string{unlock}})
			status, body = h.authorize(day(6), hold, driver, car, unlock)
			require.Equal(t, http.StatusOK, status, body)
			for _, ask := range [][2]string{{"", org}, {toCrew, crew}} {
				status, body = h.authorize(day(6), ask[0], ask[1], car, unlock)
				assert.Equal(t, http.StatusForbidden, status, body)
				assert.Equal(t, CodeExclusiveHold, body["code"])
			}

			// Offline too: the crew's proof, replayed, has the ability suspended.
			mixed := h.grantTo(org, crew, "mixed", delegation.Record{Covers: delegation.Covers{Vehicle: car}, Abilities: []string{unlock, "telemetry:read"}})
			h.clock = day(6)
			status, p, body := h.proof(mixed, car, crew)
			require.Equal(t, http.StatusOK, status, body)
			assert.Equal(t, []string{unlock}, p.Coverage.Suspended)
			_, err := proof.Verify(t.Context(), p, proof.Anchors{})
			assert.NoError(t, err)
		})
	}
}

// A tag edit whose author could not have granted what a grant over the tag hands
// out does not count for it: the version before stands. So it stands for a hold
// too, and for everybody it is held against.
func TestExclusiveHold_EditThatDoesNotCount(t *testing.T) {
	const unlock = "command:unlock"
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			car, tagger, driver := carOf(org), org+"-tagger", org+"-driver"
			h.fleet(org)
			put := func(as, collection, key string, record any) {
				t.Helper()
				status, body := h.do(http.MethodPut, "/orgs/"+org+"/"+collection+"/"+key, as, record)
				require.Contains(t, []int{http.StatusOK, http.StatusCreated}, status, body)
			}
			tag := "at://" + org + "/" + delegation.CollectionTag + "/t"
			put(org, delegation.CollectionTag, "t", map[string]any{"name": "t"})
			m := delegation.MembershipRecord{Tag: tag, Vehicle: car, JoinedAt: day(1)}
			put(org, delegation.CollectionTagMembership, "m", m)
			// May edit the tag, but could not have let anybody unlock.
			h.grantRole(org, roleRecord(org, tagger, delegation.Covers{Tag: tag}, "tag:write"))
			h.clock = day(3)
			left := m
			left.LeftAt = tp(day(3))
			put(tagger, delegation.CollectionTagMembership, "m", left)

			h.clock = day(5)
			mixed := h.grantTo(org, org+"-crew", "mixed", delegation.Record{Covers: delegation.Covers{Vehicle: car}, Abilities: []string{unlock, "telemetry:read"}})
			hold := h.grantTo(org, driver, "hold", delegation.Record{Covers: delegation.Covers{Tag: tag}, Abilities: []string{unlock}, Exclusive: []string{unlock}})
			status, body := h.authorize(day(6), hold, driver, car, unlock)
			require.Equal(t, http.StatusOK, status, body)
			status, body = h.authorize(day(6), "", org, car, unlock)
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Equal(t, CodeExclusiveHold, body["code"])
			status, p, body := h.proof(mixed, car, org+"-crew")
			require.Equal(t, http.StatusOK, status, body)
			assert.Equal(t, []string{unlock}, p.Coverage.Suspended)
			_, err := proof.Verify(t.Context(), p, proof.Anchors{})
			assert.NoError(t, err)

			// The org's own edit counts, and the hold is over.
			h.clock = day(7)
			left.LeftAt = tp(day(7))
			put(org, delegation.CollectionTagMembership, "m", left)
			status, body = h.authorize(day(8), "", org, car, unlock)
			assert.Equal(t, http.StatusOK, status, body)
		})
	}
}

// Who holds a car exclusively may pass that on, also when its grant doesn't say so
// (redelegate.exclusive). The newer hold is in force against the older one too.
func TestExclusiveHold_PassedOn(t *testing.T) {
	const unlock = "command:unlock"
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			car, platform, driver := carOf(org), org+"-platform", org+"-driver"
			h.fleet(org)
			h.publish(platform)
			status, body := h.do(http.MethodPost, "/orgs/"+platform, platform, nil)
			require.Equal(t, http.StatusCreated, status, body)
			h.grantRole(platform, roleRecord(platform, admin, delegation.Covers{Inherit: true}, "org:admin", "org:members", "delegation:create"))
			h.clock = day(1)
			own := h.grantTo(org, platform, "own", delegation.Record{Covers: delegation.Covers{Vehicle: car}, Abilities: []string{unlock}, Exclusive: []string{unlock},
				Redelegate: delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: 1}})
			status, body = h.authorize(day(2), own, platform, car, unlock)
			require.Equal(t, http.StatusOK, status, body)
			h.clock = day(3)
			passed := h.grantTo(platform, driver, "passed", delegation.Record{Covers: delegation.Covers{Vehicle: car}, Basis: []string{own}, Abilities: []string{unlock}, Exclusive: []string{unlock}})
			status, body = h.authorize(day(4), passed, driver, car, unlock)
			require.Equal(t, http.StatusOK, status, body)
			status, body = h.authorize(day(4), own, platform, car, unlock)
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Equal(t, CodeExclusiveHold, body["code"])
		})
	}
}
