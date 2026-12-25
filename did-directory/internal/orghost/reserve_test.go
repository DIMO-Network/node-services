package orghost

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
)

// A caller whose requests have used up its share can still take access back, in
// every way there is, and do nothing else. What it is refused doesn't cost it that.
func TestShare_LeavesRoomToTakeAccessBack(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			car, to, member := carOf(org), org+"-to", org+"-m"
			h.fleet(org)
			tag := "at://" + org + "/" + delegation.CollectionTag + "/fleet"
			h.versions(org, delegation.CollectionTag, "fleet", 1, []byte(`{"name":"fleet"}`))
			text := func(v any) []byte { b, err := json.Marshal(v); require.NoError(t, err); return b }
			grant := func(change func(*delegation.Record)) []byte {
				rec := delegation.Record{Type: delegation.TypeDelegation, From: org, To: to, Covers: delegation.Covers{Vehicle: car}, Validity: span(1, 90), DataWindow: span(1, 80),
					Abilities: []string{"telemetry:read", "location:precise"}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1)}
				change(&rec)
				return policy(t, &rec)
			}
			role := func(end int) []byte {
				rec := roleRecord(org, member, delegation.Covers{Vehicle: car}, "delegation:create", "telemetry:read", "location:precise")
				rec.Validity.To = tp(day(end))
				return policy(t, &rec)
			}
			ends := func(r *delegation.Record) { r.Validity.To = tp(day(50)) }
			same, longer := func(*delegation.Record) {}, func(r *delegation.Record) { r.Validity.To = tp(day(95)) }
			leg, in := delegation.CustodyPeriod{Vehicle: car, Holder: to, From: day(2)}, delegation.MembershipRecord{Tag: tag, Vehicle: car, JoinedAt: day(1)}
			over, left := leg, in
			over.Until, left.LeftAt = tp(day(3)), tp(day(3))
			h.versions(org, delegation.CollectionRole, "member", 1, role(300))
			h.clock = day(4)

			n := 0
			grants := "/orgs/" + org + "/" + delegation.CollectionDelegation
			// stored puts record under a new key.
			stored := func(collection string, record []byte) string {
				n++
				key := fmt.Sprintf("k%d", n)
				h.versions(org, collection, key, 1, record)
				return "/orgs/" + org + "/" + collection + "/" + key
			}
			waits := func(record []byte) string {
				path := stored(delegation.CollectionDelegation, grant(same))
				key := path[len(grants)+1:]
				require.NoError(t, st.AddPending(t.Context(), store.Pending{ID: org + key, Org: org, Collection: delegation.CollectionDelegation, RKey: key, Record: record, CommittedBy: member, CreatedAt: day(1)}))
				return "/orgs/" + org + "/pending/" + org + key
			}
			revoke := func(uris any) map[string]any {
				return map[string]any{"member": member, "since": "2020-01-01T00:00:00Z", "uris": uris}
			}
			written := func() string {
				n++
				key := fmt.Sprintf("k%d", n)
				_, err := h.repo.Put(t.Context(), org, delegation.CollectionDelegation, key, grant(same), member, nil, nil)
				require.NoError(t, err)
				return "at://" + org + "/" + delegation.CollectionDelegation + "/" + key
			}

			back := map[string]func() (string, string, any){
				"tombstone": func() (string, string, any) {
					return http.MethodDelete, stored(delegation.CollectionDelegation, grant(same)), nil
				},
				"withdraw": func() (string, string, any) { return http.MethodDelete, waits(grant(longer)), nil },
				"grant ends": func() (string, string, any) {
					return http.MethodPut, stored(delegation.CollectionDelegation, grant(same)), grant(ends)
				},
				"grant for less": func() (string, string, any) {
					return http.MethodPut, stored(delegation.CollectionDelegation, grant(same)), grant(func(r *delegation.Record) { r.Abilities = r.Abilities[:1] })
				},
				"role ends": func() (string, string, any) {
					return http.MethodPut, stored(delegation.CollectionRole, role(90)), role(50)
				},
				"leg ends": func() (string, string, any) {
					return http.MethodPut, stored(delegation.CollectionCustody, text(leg)), text(over)
				},
				"membership ends": func() (string, string, any) {
					return http.MethodPut, stored(delegation.CollectionTagMembership, text(in)), text(left)
				},
				"approves the end": func() (string, string, any) { return http.MethodPost, waits(grant(ends)) + "/approve", nil },
				"what one wrote": func() (string, string, any) {
					return http.MethodPost, "/orgs/" + org + "/revoke-authored-by", revoke([]string{written()})
				},
			}
			others := map[string]func() (string, string, any){
				"reads": func() (string, string, any) { return http.MethodGet, grants, nil },
				"same again": func() (string, string, any) {
					return http.MethodPut, stored(delegation.CollectionDelegation, grant(same)), grant(same)
				},
				"longer": func() (string, string, any) {
					return http.MethodPut, stored(delegation.CollectionDelegation, grant(same)), grant(longer)
				},
				"new key": func() (string, string, any) { return http.MethodPut, grants + "/new", grant(ends) },
				"new":     func() (string, string, any) { return http.MethodPost, grants, grant(ends) },
				"no record": func() (string, string, any) {
					return http.MethodPut, stored(delegation.CollectionDelegation, grant(same)), []byte("{")
				},
				"approves longer":  func() (string, string, any) { return http.MethodPost, waits(grant(longer)) + "/approve", nil },
				"approves nothing": func() (string, string, any) { return http.MethodPost, "/orgs/" + org + "/pending/none/approve", nil },
				"lists what one wrote": func() (string, string, any) {
					return http.MethodPost, "/orgs/" + org + "/revoke-authored-by", revoke(nil)
				},
			}
			for name, request := range back {
				t.Run(name, func(t *testing.T) {
					method, path, body := request()
					h.auth.UseProofStore(store.NewMemoryProofs(0), 1, nil)
					status, _ := h.do(http.MethodGet, grants, org, nil)
					require.Equal(t, http.StatusOK, status)
					for name, other := range others {
						method, path, body := other()
						status, out := h.do(method, path, org, body)
						assert.Equal(t, http.StatusTooManyRequests, status, "%s: %v", name, out)
					}
					status, out := h.do(method, path, org, body)
					assert.Equal(t, http.StatusOK, status, out)
					// And of that there is as much as of everything else.
					method, path, body = request()
					status, _ = h.do(method, path, org, body)
					assert.Equal(t, http.StatusTooManyRequests, status)
				})
			}
		})
	}
}
