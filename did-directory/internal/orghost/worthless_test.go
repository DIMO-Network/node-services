package orghost

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
)

// A partner that may let others hold one ability exclusively claims to have given away
// more than it has. That is worth nothing and changes nobody's answer, whatever the claim
// names as its basis.
func TestAuthorize_WorthlessClaim(t *testing.T) {
	const unlock, write, read = "command:unlock", "telemetry:write", "telemetry:read"
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			owner := newOrgDID()
			car, partner, relay := carOf(owner), owner+"-partner", owner+"-relay"
			h.fleet(owner)
			h.publish(partner)
			status, body := h.do(http.MethodPost, "/orgs/"+partner, partner, nil)
			require.Equal(t, http.StatusCreated, status, body)
			h.grantRole(partner, roleRecord(partner, admin, delegation.Covers{Inherit: true}, "org:admin", "org:members", "delegation:create"))
			put := func(org, key string, rec delegation.Record) string {
				t.Helper()
				status, body := h.do(http.MethodPut, "/orgs/"+org+"/"+delegation.CollectionDelegation+"/"+key, org, rec)
				if status == http.StatusAccepted { // an admin approves what gives live abilities
					status, body = h.do(http.MethodPost, "/orgs/"+org+"/pending/"+body["pending"].(string)+"/approve", admin, nil)
				}
				require.Equal(t, http.StatusCreated, status, body)
				return "at://" + org + "/" + delegation.CollectionDelegation + "/" + key
			}
			give := func(to, key string, redelegate delegation.Redelegate, ability string) string {
				t.Helper()
				rec := readGrant(owner, to, car, 1, redelegate)
				rec.Abilities = []string{ability}
				return put(owner, key, rec)
			}
			give(relay, "relay", noRedelegation, write)
			partners := give(partner, "partner", delegation.Redelegate{Mode: delegation.RedelegateAttenuated, MaxDepth: 1, Exclusive: true}, unlock)
			h.clock = day(2)
			allYes := func(when string) {
				t.Helper()
				for _, q := range []AuthorizeRequest{
					{Caller: owner, Abilities: []string{unlock}}, {Caller: owner, Abilities: []string{write}},
					{Caller: relay, Abilities: []string{write}}, {Caller: owner, Abilities: []string{read}},
				} {
					q.Vehicle, q.AnyGrant = car, true
					status, body := h.do(http.MethodPost, authorizePath, dauthDID, q)
					assert.Equal(t, http.StatusOK, status, "%s, %s for %v: %v", when, q.Caller, q.Abilities, body)
				}
			}
			allYes("before")
			for key, bases := range map[string][]string{
				"one":     {partners},
				"missing": {partners, "at://" + partner + "/" + delegation.CollectionDelegation + "/nothing-here"},
				"nowhere": {partners, "at://" + owner + "-elsewhere/" + delegation.CollectionDelegation + "/x"},
			} {
				rec := readGrant(partner, owner+"-x", car, 1, noRedelegation, bases...)
				rec.Covers = delegation.Covers{Vehicle: car}
				rec.Abilities, rec.Exclusive = []string{unlock, write}, []string{unlock}
				put(partner, "claim-"+key, rec)
				allYes(key)
			}
		})
	}
}
