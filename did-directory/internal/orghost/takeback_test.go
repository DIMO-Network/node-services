package orghost

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
)

// versions stores n versions of one record as they are, past every limit.
func (h *host) versions(org, collection, key string, n int, record []byte) {
	h.t.Helper()
	st := h.repo.Store
	first, err := st.Head(h.t.Context(), org)
	require.NoError(h.t, err)
	head, commits := first, make([]repo.Committed, 0, n)
	for i := range n {
		c := repo.Committed{Commit: repo.Commit{DID: org, Seq: head.Seq + 1, Prev: head.CID, Rev: fmt.Sprintf("zz%s%06d", key, i), Op: repo.OpUpdate, Collection: collection, RKey: key, CommittedAt: day(1), Record: record}}
		if i == 0 {
			c.Op = repo.OpCreate
		}
		c.CID, err = c.Commit.CID()
		require.NoError(h.t, err)
		head, commits = store.Head{Seq: c.Seq, CID: c.CID, Rev: c.Rev}, append(commits, c)
	}
	require.NoError(h.t, st.AppendAfter(h.t.Context(), first, commits...))
}

// No limit refuses what takes access back. A record whose key has had all the
// versions there may be, or is larger than any may be now, can be ended and
// tombstoned, and written again after that.
func TestLimits_LetAccessBeTakenBack(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			car := carOf(org)
			h.fleet(org)
			tag := "at://" + org + "/" + delegation.CollectionTag + "/fleet"
			text := func(v any) []byte { b, err := json.Marshal(v); require.NoError(t, err); return b }
			grant := func(end int, pad int, live ...string) []byte {
				return policy(t, &delegation.Record{Type: delegation.TypeDelegation, From: org, To: org + "-to", Covers: delegation.Covers{Vehicle: car}, Validity: span(1, end),
					Abilities: append([]string{"telemetry:read", "telemetry:" + strings.Repeat("x", 1+pad)}, live...), Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1)})
			}
			leg := delegation.CustodyPeriod{Vehicle: car, Holder: org + "-to", From: day(2)}
			member := delegation.MembershipRecord{Tag: tag, Vehicle: car, JoinedAt: day(1)}
			over, left, other, elsewhere := leg, member, leg, member
			over.Until, left.LeftAt = tp(day(3)), tp(day(1))
			left.JoinedAt = member.JoinedAt
			left.LeftAt = tp(day(3))
			other.Holder, elsewhere.JoinedAt = org+"-other", day(2)
			h.clock = day(4)
			const kb = 1 << 10
			for _, c := range []struct {
				name, collection string
				n                int
				was, change, end []byte
			}{
				{"versions-leg", delegation.CollectionCustody, maxKeyVersions, text(leg), text(other), text(over)},
				{"versions-membership", delegation.CollectionTagMembership, maxKeyVersions, text(member), text(elsewhere), text(left)},
				{"versions-grant", delegation.CollectionDelegation, maxKeyVersions, grant(90, 0), grant(91, 0), grant(80, 0)},
				{"bytes-grant", delegation.CollectionDelegation, 80, grant(90, 60*kb), grant(91, 60*kb), grant(80, 60*kb)},
				{"large-grant", delegation.CollectionDelegation, 1, grant(90, 200*kb), grant(91, 200*kb), grant(80, 200*kb)},
			} {
				t.Run(c.name, func(t *testing.T) {
					h.versions(org, c.collection, c.name, c.n, c.was)
					path := "/orgs/" + org + "/" + c.collection + "/" + c.name
					put := func(record []byte) int {
						status, body := h.do(http.MethodPut, path, org, record)
						if status >= 300 {
							t.Log(body["error"])
						}
						return status
					}
					assert.Equal(t, http.StatusBadRequest, put(c.change))
					assert.Equal(t, http.StatusOK, put(c.end))
					assert.Equal(t, http.StatusBadRequest, put(c.was), "that would give it back")
					status, body := h.do(http.MethodDelete, path, org, nil)
					assert.Equal(t, http.StatusOK, status, body)
					if c.name != "large-grant" {
						assert.Equal(t, http.StatusCreated, put(c.was), "the key is not dead")
						status, body = h.do(http.MethodDelete, path, org, nil)
						assert.Equal(t, http.StatusOK, status, body)
					}
				})
			}

			t.Run("waiting", func(t *testing.T) {
				require.NoError(t, st.AddPending(t.Context(), store.Pending{ID: "p", Org: org, Collection: delegation.CollectionDelegation, RKey: "p", Record: grant(90, 900*kb), CommittedBy: org + "-m", CreatedAt: day(1)}))
				status, body := h.do(http.MethodDelete, "/orgs/"+org+"/pending/p", org+"-m", nil)
				assert.Equal(t, http.StatusOK, status, body)
			})
			t.Run("more than a request reads", func(t *testing.T) {
				// Grants over the tag that take more than that together.
				rec := delegation.Record{Type: delegation.TypeDelegation, From: org, To: org + "-to", Covers: delegation.Covers{Tag: tag}, Validity: span(1, 90),
					Abilities: []string{"telemetry:read", "telemetry:" + strings.Repeat("x", 900*kb)}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1)}
				for i := range 10 {
					h.versions(org, delegation.CollectionDelegation, fmt.Sprintf("over%d", i), 1, policy(t, &rec))
				}
				h.versions(org, delegation.CollectionTagMembership, "in", 1, text(member))
				path := "/orgs/" + org + "/" + delegation.CollectionTagMembership + "/in"
				status, body := h.do(http.MethodPut, path, org, text(left))
				assert.Equal(t, http.StatusOK, status, body)
				// Somebody with more roles than are read for one question.
				f := &flood{t: t, s: &Server{repo: h.repo}, by: org + "-by"}
				f.roles(org, org+"-many", requestBudget.Histories+100, 0)
				var uris []string
				for i := range 1000 {
					uris = append(uris, fmt.Sprintf("at://%s/%s/%s-many%d", org, delegation.CollectionRole, org, i))
				}
				status, body = h.do(http.MethodDelete, "/orgs/"+org+"/"+delegation.CollectionRole+"/"+org+"-many2000", org, nil)
				assert.Equal(t, http.StatusOK, status, body)
				// As many as a list has on one page, in one body.
				status, body = h.do(http.MethodPost, "/orgs/"+org+"/revoke-authored-by", org, map[string]any{"member": org + "-by", "since": "2020-01-01T00:00:00Z", "uris": uris})
				require.Equal(t, http.StatusOK, status, body)
				assert.Len(t, body["revoked"], len(uris))
			})
		})
	}
}

// A key whose versions are more than a request reads goes on being that after a
// tombstone. The membership is written again under another one.
func TestMembership_AgainUnderAnotherKey(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			h.fleet(org)
			h.clock = day(3)
			car, insurer, base := carOf(org), org+"-insurer", "/orgs/"+org+"/"+delegation.CollectionTagMembership
			tag := "at://" + org + "/" + delegation.CollectionTag + "/again"
			status, body := h.do(http.MethodPut, "/orgs/"+org+"/"+delegation.CollectionTag+"/again", org, delegation.Tag{Name: "again"})
			require.Equal(t, http.StatusCreated, status, body)
			g := h.grantTo(org, insurer, "insurer", delegation.Record{Covers: delegation.Covers{Tag: tag}, Abilities: []string{"telemetry:read"}})
			in := delegation.MembershipRecord{Tag: tag, Vehicle: car, JoinedAt: day(1)}
			data, err := json.Marshal(in)
			require.NoError(t, err)
			h.versions(org, delegation.CollectionTagMembership, "old", requestBudget.Bytes/(1<<10), data)
			ask := func() int {
				status, _ := h.authorize(day(4), g, insurer, car, "telemetry:read")
				return status
			}
			require.Equal(t, http.StatusInternalServerError, ask())
			status, body = h.do(http.MethodDelete, base+"/old", org, nil)
			require.Equal(t, http.StatusOK, status, body)
			status, body = h.do(http.MethodPut, base+"/new", org, in)
			require.Equal(t, http.StatusCreated, status, body)
			assert.Equal(t, http.StatusOK, ask())
		})
	}
}

// Less access is all that may differ: with anything else the write is one like any
// other, and has the limits.
func TestGivesLess(t *testing.T) {
	grant := func(change func(*delegation.Record)) json.RawMessage {
		rec := delegation.Record{Type: delegation.TypeDelegation, From: "did:dimo:a", To: "did:dimo:b", Covers: delegation.Covers{Vehicle: "did:dimo:car"}, Validity: span(1, 90), DataWindow: span(1, 80),
			Abilities: []string{"telemetry:read", "command:lock", "location:precise"}, Exclusive: []string{"command:lock"}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1)}
		change(&rec)
		return policy(t, &rec)
	}
	live := grant(func(*delegation.Record) {})
	for name, c := range map[string]struct {
		change func(*delegation.Record)
		want   bool
	}{
		"nothing":                   {func(*delegation.Record) {}, false},
		"issued again":              {func(r *delegation.Record) { r.CreatedAt = day(2) }, false},
		"ends sooner":               {func(r *delegation.Record) { r.Validity.To, r.CreatedAt = tp(day(50)), day(2) }, true},
		"reaches less":              {func(r *delegation.Record) { r.DataWindow.To = tp(day(50)) }, true},
		"ends later":                {func(r *delegation.Record) { r.Validity.To = tp(day(95)) }, false},
		"has no end":                {func(r *delegation.Record) { r.Validity.To = nil }, false},
		"ends sooner, reaches more": {func(r *delegation.Record) { r.Validity.To, r.DataWindow.To = tp(day(50)), tp(day(85)) }, false},
		"ends sooner, allows more": {func(r *delegation.Record) {
			r.Validity.To = tp(day(50))
			r.Abilities = append(r.Abilities, "command:unlock")
		}, false},
		"reaches back less":        {func(r *delegation.Record) { r.DataWindow.From = tp(day(20)) }, true},
		"reaches back more":        {func(r *delegation.Record) { r.DataWindow.From = nil }, false},
		"begins later":             {func(r *delegation.Record) { r.Validity.From = tp(day(20)) }, false},
		"allows less":              {func(r *delegation.Record) { r.Abilities = r.Abilities[:2] }, true},
		"holds nothing any more":   {func(r *delegation.Record) { r.Abilities, r.Exclusive = r.Abilities[:1], nil }, true},
		"holds for others as well": {func(r *delegation.Record) { r.Exclusive = nil }, false},
		"allows something else": {func(r *delegation.Record) {
			r.Abilities, r.Exclusive = []string{"telemetry:read", "command:unlock"}, nil
		}, false},
		"allows less, ends later":     {func(r *delegation.Record) { r.Abilities, r.Validity.To = r.Abilities[:2], tp(day(95)) }, false},
		"ends sooner, for another":    {func(r *delegation.Record) { r.Validity.To, r.To = tp(day(50)), "did:dimo:c" }, false},
		"ends sooner, begins earlier": {func(r *delegation.Record) { r.Validity = span(0, 50) }, false},
	} {
		assert.Equal(t, c.want, givesLess(delegation.CollectionDelegation, live, grant(c.change)), name)
	}
	role := func(abilities, mayGive []string) json.RawMessage {
		rec := roleRecord("did:dimo:a", "did:dimo:b", delegation.Covers{Vehicle: "did:dimo:car"}, abilities...)
		rec.Constraints = &delegation.RoleConstraints{MaxVehicles: 1, Abilities: mayGive}
		return policy(t, &rec)
	}
	all := []string{"delegation:create", "telemetry:read", "location:precise"}
	was := role(all, all[1:])
	assert.True(t, givesLess(delegation.CollectionRole, was, role(all[:2], all[1:2])))
	assert.False(t, givesLess(delegation.CollectionRole, role(all, all[2:]), role(all[:2], nil)), "without a list it may give all it has")
	assert.False(t, givesLess(delegation.CollectionTag, []byte(`{"name":"a"}`), []byte(`{"name":"b"}`)))
}

// A grant over a tag that many cars left. The list goes on over pages past those, and
// past one that takes too much by itself.
func TestDelegationVehicles_PagesPastWhatLeft(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			usual := requestBudget
			defer func() { requestBudget = usual }()
			h := newHost(t, st)
			org := newOrgDID()
			h.fleet(org)
			h.clock = day(9)
			tag := "at://" + org + "/" + delegation.CollectionTag + "/fleet"
			h.versions(org, delegation.CollectionTag, "fleet", 1, []byte(`{"name":"fleet"}`))
			rec := delegation.Record{Type: delegation.TypeDelegation, From: org, To: renter, Covers: delegation.Covers{Tag: tag}, Validity: span(1, 90), AfterRemoval: delegation.Drop,
				Abilities: []string{"telemetry:read"}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1)}
			h.versions(org, delegation.CollectionDelegation, "over", 1, policy(t, &rec))
			var want []string
			for i := range 90 {
				car := fmt.Sprintf("did:dimo:c%03d", i)
				m := delegation.MembershipRecord{Tag: tag, Vehicle: car, JoinedAt: day(1)}
				n := 1
				switch i {
				case 40:
					n = 60 // more versions than are read for one request
				case 5, 85:
					want = append(want, car)
				default:
					m.LeftAt = tp(day(2))
				}
				data, err := json.Marshal(m)
				require.NoError(t, err)
				h.versions(org, delegation.CollectionTagMembership, fmt.Sprintf("m%03d", i), n, data)
				if m.LeftAt == nil {
					h.control(car, org)
				}
			}
			requestBudget.Bytes = 60 << 10
			got, unread, pages := []string{}, []any{}, 0
			for next := ""; ; pages++ {
				require.Less(t, pages, 20)
				status, body := h.do(http.MethodGet, "/orgs/"+org+"/delegations/over/vehicles"+next, renter, nil)
				require.Equal(t, http.StatusOK, status, body)
				for _, v := range body["vehicles"].([]any) {
					got = append(got, v.(map[string]any)["vehicle"].(string))
				}
				if u, ok := body["unread"].([]any); ok {
					unread = append(unread, u...)
				}
				after, ok := body["next"].(string)
				if !ok {
					break
				}
				next = "?after=" + after
			}
			assert.Equal(t, want, got)
			assert.Equal(t, []any{"did:dimo:c040"}, unread)
			assert.Greater(t, pages, 1)
			status, body := h.do(http.MethodGet, "/orgs/"+org+"/delegations/over/vehicles?limit=1", renter, nil)
			require.Equal(t, http.StatusOK, status, body)
			assert.Equal(t, want[0], body["next"], "a full page has one too")
		})
	}
}
