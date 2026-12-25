package orghost

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A source sends data about many cars under its own identity, so din asks with
// anyGrant and the host finds the grant (docs/2026-10-24-sources.md).

const relay = "did:dimo:flespi"

// writeGrant has org let `to` write telemetry about car,
// and returns the grant's URI.
func (h *host) writeGrant(org, to, car string) string {
	h.t.Helper()
	return h.writeGrantAs("source", org, to, car)
}

func (h *host) writeGrantAs(rkey, org, to, car string) string {
	h.t.Helper()
	rec := delegation.Record{
		Type: delegation.TypeDelegation, From: org, To: to,
		Covers: delegation.Covers{Vehicle: car}, Abilities: []string{"telemetry:write"},
		Validity:   delegation.Window{From: tp(day(1))},
		Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1),
	}
	status, body := h.do(http.MethodPut, "/orgs/"+org+"/"+delegation.CollectionDelegation+"/"+rkey, org, rec)
	require.Equal(h.t, http.StatusCreated, status, body)
	return body["uri"].(string)
}

func (h *host) authorizeAny(caller, vehicle string, abilities ...string) (int, map[string]any) {
	h.t.Helper()
	return h.do(http.MethodPost, "/authorize", dauthDID, AuthorizeRequest{AnyGrant: true, Caller: caller, Vehicle: vehicle, Abilities: abilities})
}

func TestAuthorizeAnyGrant_SourceWrites(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	car := carOf(org)
	h.fleet(org)
	uri := h.writeGrant(org, relay, car)
	h.clock = day(5)

	status, body := h.authorizeAny(relay, car, "telemetry:write")
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, []any{"telemetry:write"}, body["live"])
	assert.Equal(t, uri, body["chain"].([]any)[0], "the chain says which grant answered")

	status, body = h.authorizeAny(relay, car, "telemetry:read")
	assert.Equal(t, http.StatusForbidden, status, body)
	assert.Equal(t, CodeNotCovered, body["code"], "writing about a car is not reading it")

	other := newOrgDID()
	h.fleet(other)
	h.clock = day(5)
	status, body = h.authorizeAny(relay, carOf(other), "telemetry:write")
	assert.Equal(t, http.StatusForbidden, status, body)
	assert.Equal(t, CodeNotCovered, body["code"], "a car nobody granted")

	// The controller needs no grant to write about its own car.
	status, body = h.authorizeAny(org, car, "telemetry:write")
	assert.Equal(t, http.StatusOK, status, body)

	status, body = h.do(http.MethodDelete, "/orgs/"+org+"/"+delegation.CollectionDelegation+"/source", org, nil)
	require.Equal(t, http.StatusOK, status, body)
	status, body = h.authorizeAny(relay, car, "telemetry:write")
	assert.Equal(t, http.StatusForbidden, status, body)
	assert.Equal(t, CodeNotCovered, body["code"], "a revoked grant is one of many, so the answer is about the car")
}

// A relay run as an org: the grant is to the org, and the server that signs
// in is a member whose role lets it write.
func TestAuthorizeAnyGrant_SourceOrgMember(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	car := carOf(org)
	h.fleet(org)

	relayOrg := newOrgDID()
	server := relayOrg + "-ingest"
	h.publish(relayOrg)
	status, body := h.do(http.MethodPost, "/orgs/"+relayOrg, relayOrg, nil)
	require.Equal(t, http.StatusCreated, status, body)
	h.writeGrant(org, relayOrg, car)
	h.clock = day(5)

	status, body = h.authorizeAny(server, car, "telemetry:write")
	assert.Equal(t, http.StatusForbidden, status, body, "not a member yet")

	h.grantRole(relayOrg, roleRecord(relayOrg, server, delegation.Covers{Inherit: true}, "telemetry:write"))
	status, body = h.authorizeAny(server, car, "telemetry:write")
	assert.Equal(t, http.StatusOK, status, body)
}

// A relay holds a grant per car. The host answers each car with its own grant,
// and still finds one that reaches the car through a tag.
func TestAuthorizeAnyGrant_ManyGrants(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			h.fleet(org)
			relay := org + "-relay"
			carN := func(i int) string { return fmt.Sprintf("%s-car-%d", org, i) }
			put := func(collection, rkey string, body any) string {
				t.Helper()
				status, out := h.do(http.MethodPut, "/orgs/"+org+"/"+collection+"/"+rkey, org, body)
				require.Equal(t, http.StatusCreated, status, out)
				return out["uri"].(string)
			}
			grant := func(covers delegation.Covers) delegation.Record {
				return delegation.Record{
					Type: delegation.TypeDelegation, From: org, To: relay, Covers: covers, Abilities: []string{"telemetry:write"},
					Validity:   delegation.Window{From: tp(day(1))},
					Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1),
				}
			}
			const n = 50
			uris := make([]string, n)
			for i := range uris {
				h.control(carN(i), org)
				uris[i] = put(delegation.CollectionDelegation, fmt.Sprintf("car-%d", i), grant(delegation.Covers{Vehicle: carN(i)}))
			}
			ungranted, tagged := org+"-ungranted", org+"-tagged"
			h.control(ungranted, org)
			h.control(tagged, org)
			tag := put(delegation.CollectionTag, "relayed", `{"name":"relayed"}`)
			put("network.dimo.org.tagMembership", "m1", delegation.MembershipRecord{Tag: tag, Vehicle: tagged, JoinedAt: day(1)})
			byTag := put(delegation.CollectionDelegation, "fleet", grant(delegation.Covers{Tag: tag}))
			h.clock = day(5)

			for i := range uris {
				status, body := h.authorizeAny(relay, carN(i), "telemetry:write")
				require.Equal(t, http.StatusOK, status, body)
				require.Equal(t, uris[i], body["chain"].([]any)[0])
			}
			status, body := h.authorizeAny(relay, ungranted, "telemetry:write")
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Equal(t, CodeNotCovered, body["code"])
			status, body = h.authorizeAny(relay, tagged, "telemetry:write")
			require.Equal(t, http.StatusOK, status, body)
			assert.Equal(t, byTag, body["chain"].([]any)[0])
		})
	}
}

func TestAuthorizeAnyGrant_TakesNoURI(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	status, body := h.do(http.MethodPost, "/authorize", dauthDID, AuthorizeRequest{
		AnyGrant: true, URI: "at://did:dimo:x/" + delegation.CollectionDelegation + "/y",
		Caller: relay, Vehicle: "did:dimo:car", Abilities: []string{"telemetry:write"},
	})
	assert.Equal(t, http.StatusBadRequest, status, body)
}
