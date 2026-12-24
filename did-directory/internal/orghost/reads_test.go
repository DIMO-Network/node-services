package orghost

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readCounter counts what a question makes the host read.
type readCounter struct {
	store.Store
	histories, bytes int
}

func (r *readCounter) Roles(ctx context.Context, org, member string) ([]store.Stored, error) {
	out, err := r.Store.Roles(ctx, org, member)
	return r.count(out, err)
}

func (r *readCounter) GrantsUnder(ctx context.Context, q store.GrantQuery) ([]store.Stored, error) {
	out, err := r.Store.GrantsUnder(ctx, q)
	return r.count(out, err)
}

func (r *readCounter) count(out []store.Stored, err error) ([]store.Stored, error) {
	for _, st := range out {
		r.bytes += len(st.Record)
	}
	return out, err
}

func (r *readCounter) KeyCommits(ctx context.Context, org, collection, rkey string) ([]repo.Committed, error) {
	out, err := r.Store.KeyCommits(ctx, org, collection, rkey)
	r.histories++
	for _, c := range out {
		r.bytes += len(c.Record)
	}
	return out, err
}

// roles has org give member n roles, each with a record of about size bytes.
func (f *flood) roles(org, member string, n, size int) {
	f.t.Helper()
	st, did := f.s.repo.Store, f.prefix+org
	f.put(org, delegation.CollectionTag, "first-of-"+member, delegation.Tag{Name: "x"})
	first, err := st.Head(f.t.Context(), did)
	require.NoError(f.t, err)
	rec := delegation.Record{Type: delegation.TypeRole, From: did, To: f.prefix + member, Covers: delegation.Covers{Inherit: true}, Abilities: []string{"telemetry:read"}, CreatedAt: day(1)}
	if size > 0 {
		rec.Abilities = append(rec.Abilities, "telemetry:"+strings.Repeat("x", size))
	}
	data, head, commits := policy(f.t, &rec), first, make([]repo.Committed, 0, n)
	for i := range n {
		c := repo.Committed{Commit: repo.Commit{DID: did, Seq: head.Seq + 1, Prev: head.CID, Rev: fmt.Sprintf("z%s%06d", member, i), Op: repo.OpCreate, Collection: delegation.CollectionRole,
			RKey: fmt.Sprint(member, i), CommittedAt: day(1), Record: data}}
		c.CID, err = c.Commit.CID()
		require.NoError(f.t, err)
		head, commits = store.Head{Seq: c.Seq, CID: c.CID, Rev: c.Rev}, append(commits, c)
	}
	require.NoError(f.t, st.AppendAfter(f.t.Context(), first, commits...))
}

// Who sold the car writes roles, to the buyer's relay and staff, and to a reader
// of another one who had it before. None of them waits for that. Whoever nothing
// covers hears that not everything was looked at.
func TestAuthorize_FormerControllersRoles(t *testing.T) {
	const read, write, many = "telemetry:read", "telemetry:write", 2500
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "first", "seller", "last", "buyer")
			f.grant("buyer", "relay", "relay", delegation.Record{Abilities: []string{read, write}})
			f.grant("first", "reader", "reader", delegation.Record{Abilities: []string{read}})
			f.roles("buyer", "staff", 1, 0)
			f.roles("last", "clerk", 1, 0)
			counted := &readCounter{Store: st}
			f.s.repo.Store, f.s.resolver.Store = counted, counted
			ask := func(who, ability string, anyGrant bool) (string, int) {
				counted.histories = 0
				return f.says(AuthorizeRequest{AnyGrant: anyGrant, Caller: who, Abilities: []string{ability}}), counted.histories
			}
			questions := []struct {
				who, ability string
				anyGrant     bool
				want         string
			}{{"relay", write, true, "yes"}, {"relay", read, true, "yes"}, {"staff", read, false, "yes"}, {"staff", read, true, "yes"}, {"reader", read, true, "yes"}, {"clerk", read, false, "yes"}, {"clerk", read, true, "yes"}, {"nobody", write, true, CodeNotCovered}}
			before := map[int]int{}
			for i, q := range questions {
				said, n := ask(q.who, q.ability, q.anyGrant)
				require.Equal(t, q.want, said, "%+v", q)
				before[i] = n
			}
			for _, who := range []string{"relay", "staff", "reader", "clerk", "nobody"} {
				f.roles("seller", who, many, 0)
			}
			for i, q := range questions {
				said, n := ask(q.who, q.ability, q.anyGrant)
				assert.Equal(t, q.want, said, "%+v", q)
				assert.LessOrEqual(t, n, before[i], "%+v", q)
			}
			for _, anyGrant := range []bool{true, false} {
				said, n := ask("nobody", read, anyGrant)
				assert.Equal(t, "error", said)
				assert.Less(t, n, many)
			}
		})
	}
}

// Records may be stored that are larger than what is taken now, and there may be
// many. A question reads so much of them and no more, and is not answered then.
func TestAuthorize_LargeRecords(t *testing.T) {
	const read, size, most = "telemetry:read", 900_000, 12 << 20
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			f := newFlood(t, st, "owner")
			uri := f.grant("owner", "org", "g", delegation.Record{Abilities: []string{read}})
			f.roles("org", "member", 40, size)
			f.roles("owner", "member", 40, size)
			counted := &readCounter{Store: st}
			f.s.repo.Store, f.s.resolver.Store = counted, counted
			for _, req := range []AuthorizeRequest{{URI: uri}, {AnyGrant: true}, {}} {
				counted.bytes = 0
				req.Caller, req.Abilities = "member", []string{read}
				assert.Equal(t, "error", f.says(req), "%+v", req)
				assert.Less(t, counted.bytes, most, "%+v", req)
			}
		})
	}
}

// A record has to fit what one question may read.
func TestWrite_RecordTooLarge(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	org := newOrgDID()
	h.fleet(org)
	put := func(size int) (int, map[string]any) {
		return h.do(http.MethodPost, "/orgs/"+org+"/"+delegation.CollectionTag, org, delegation.Tag{Name: strings.Repeat("x", size)})
	}
	status, body := put(60 << 10)
	assert.Equal(t, http.StatusCreated, status, body)
	status, body = put(64 << 10)
	assert.Equal(t, http.StatusBadRequest, status, body)
	assert.Contains(t, body["error"], "at most 65536")
	status, _ = h.do(http.MethodPost, "/orgs/"+org+"/"+delegation.CollectionRole, org, roleRecord(org, org+"-m", delegation.Covers{Inherit: true}, "telemetry:"+strings.Repeat("x", 70_000)))
	assert.Equal(t, http.StatusBadRequest, status)
}

// The routes that list what a party holds have a limit in bytes only.
func TestLists_ReadManyRoles(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			h.fleet(org)
			h.grantRole(org, roleRecord(org, org+"-m", delegation.Covers{Inherit: true}, "telemetry:read"))
			for _, path := range []string{"/me/roles", "/me/delegations", "/me/delegations?vehicle=" + carOf(org)} {
				status, body := h.do(http.MethodGet, path, org+"-m", nil)
				assert.Equal(t, http.StatusOK, status, "%s: %v", path, body)
			}
		})
	}
}
