package orghost

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tag form of /authorize: one question about a delegation over a tag, and
// pages of the vehicles it covers, each as a question about that vehicle
// would be answered.
func TestAuthorizeTag(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			h.fleet(org)
			h.clock = day(9)
			tag := "at://" + org + "/" + delegation.CollectionTag + "/vans"
			h.versions(org, delegation.CollectionTag, "vans", 1, []byte(`{"name":"vans"}`))
			rec := delegation.Record{Type: delegation.TypeDelegation, From: org, To: renter, Covers: delegation.Covers{Tag: tag}, Validity: span(1, 90),
				Abilities: []string{"telemetry:read", "command:lock"}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1)}
			h.versions(org, delegation.CollectionDelegation, "over", 1, policy(t, &rec))
			uri := "at://" + org + "/" + delegation.CollectionDelegation + "/over"
			member := func(i int, left bool) string {
				car := fmt.Sprintf("did:dimo:v%02d", i)
				m := delegation.MembershipRecord{Tag: tag, Vehicle: car, JoinedAt: day(2)}
				if left {
					m.LeftAt = tp(day(5))
				}
				data, err := json.Marshal(m)
				require.NoError(t, err)
				h.versions(org, delegation.CollectionTagMembership, fmt.Sprintf("m%02d", i), 1, data)
				h.control(car, org)
				return car
			}
			cars := []string{member(0, false), member(1, true), member(2, false)}
			h.control("did:dimo:v99", org) // the org's, and in no tag

			ask := func(req AuthorizeRequest) (int, map[string]any) {
				req.URI, req.Caller = uri, renter
				if req.Abilities == nil {
					req.Abilities = []string{"telemetry:read", "command:lock"}
				}
				return h.do(http.MethodPost, "/authorize", dauthDID, req)
			}

			// No page asked for: the standing alone. Live abilities are left out.
			status, body := ask(AuthorizeRequest{TagQuestion: TagQuestion{Tag: tag}})
			require.Equal(t, http.StatusOK, status, body)
			assert.Equal(t, tag, body["tag"])
			assert.Equal(t, uri, body["delegation"])
			assert.Equal(t, []any{"telemetry:read"}, body["abilities"])
			assert.Equal(t, []any{uri}, body["chain"])
			assert.Empty(t, body["vehicles"])

			// Pages: every member, past and present, with its own windows and era.
			var got []map[string]any
			for after, pages := "", 0; ; pages++ {
				require.Less(t, pages, 5)
				status, body = ask(AuthorizeRequest{TagQuestion: TagQuestion{Tag: tag, Limit: 2, After: after}})
				require.Equal(t, http.StatusOK, status, body)
				for _, v := range body["vehicles"].([]any) {
					got = append(got, v.(map[string]any))
				}
				next, ok := body["next"].(string)
				if !ok {
					break
				}
				after = next
			}
			require.Len(t, got, 3)
			for i, v := range got {
				assert.Equal(t, cars[i], v["vehicle"])
				assert.EqualValues(t, 0, v["era"], "the era a question about the vehicle carries")
			}
			window := func(v map[string]any) []any {
				return v["historical"].(map[string]any)["telemetry:read"].([]any)[0].([]any)
			}
			assert.Equal(t, []any{ts(day(2)), nil}, window(got[0]))
			assert.Equal(t, []any{ts(day(2)), ts(day(5))}, window(got[1]), "a vehicle that left is readable up to its leave date")

			// The same answer a question about one vehicle gets.
			status, one := h.do(http.MethodPost, "/authorize", dauthDID, AuthorizeRequest{URI: uri, Caller: renter, Vehicle: cars[1], Abilities: []string{"telemetry:read"}})
			require.Equal(t, http.StatusOK, status, one)
			assert.Equal(t, one["historical"], got[1]["historical"])

			// Refusals are those of the vehicle form.
			for what, c := range map[string]struct {
				req  AuthorizeRequest
				code string
			}{
				"a live ability alone":   {AuthorizeRequest{Abilities: []string{"command:lock"}, TagQuestion: TagQuestion{Tag: tag}}, CodeNotCovered},
				"another tag":            {AuthorizeRequest{TagQuestion: TagQuestion{Tag: tag + "2"}}, CodeNotCovered},
				"an ability not granted": {AuthorizeRequest{Abilities: []string{"location:precise"}, TagQuestion: TagQuestion{Tag: tag}}, CodeNotCovered},
			} {
				status, body = ask(c.req)
				assert.Equal(t, http.StatusForbidden, status, what)
				assert.Equal(t, c.code, body["code"], what)
			}
			status, body = h.do(http.MethodPost, "/authorize", dauthDID, AuthorizeRequest{URI: uri, Caller: "did:dimo:stranger", Abilities: []string{"telemetry:read"}, TagQuestion: TagQuestion{Tag: tag}})
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Equal(t, CodeUnauthorized, body["code"])
			status, body = h.do(http.MethodPost, "/authorize", renter, AuthorizeRequest{URI: uri, Caller: renter, Abilities: []string{"telemetry:read"}, TagQuestion: TagQuestion{Tag: tag}})
			assert.Equal(t, http.StatusForbidden, status, "only an issuer asks: %v", body)

			for what, req := range map[string]AuthorizeRequest{
				"a vehicle beside the tag": {URI: uri, Caller: renter, Vehicle: cars[0], Abilities: []string{"telemetry:read"}, TagQuestion: TagQuestion{Tag: tag}},
				"no delegation":            {Caller: renter, Abilities: []string{"telemetry:read"}, TagQuestion: TagQuestion{Tag: tag}},
				"any grant":                {AnyGrant: true, Caller: renter, Abilities: []string{"telemetry:read"}, TagQuestion: TagQuestion{Tag: tag}},
				"a tag that is none":       {URI: uri, Caller: renter, Abilities: []string{"telemetry:read"}, TagQuestion: TagQuestion{Tag: "vans"}},
				"a page of a vehicle":      {URI: uri, Caller: renter, Vehicle: cars[0], Abilities: []string{"telemetry:read"}, TagQuestion: TagQuestion{Limit: 5}},
				"a negative limit":         {URI: uri, Caller: renter, Abilities: []string{"telemetry:read"}, TagQuestion: TagQuestion{Tag: tag, Limit: -1}},
			} {
				status, body = h.do(http.MethodPost, "/authorize", dauthDID, req)
				assert.Equal(t, http.StatusBadRequest, status, "%s: %v", what, body)
			}

			// Once the delegation is deleted, nothing.
			status, body = h.do(http.MethodDelete, "/orgs/"+org+"/"+delegation.CollectionDelegation+"/over", org, nil)
			require.Equal(t, http.StatusOK, status, body)
			status, body = ask(AuthorizeRequest{TagQuestion: TagQuestion{Tag: tag, Limit: 10}})
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Equal(t, CodeRevoked, body["code"])
		})
	}
}
