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
