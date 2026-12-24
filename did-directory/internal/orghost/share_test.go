package orghost

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/agreement"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
)

// What waits for approval is read to its end over pages.
func TestPending_Pages(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			h.fleet(org)
			record := fmt.Appendf(nil, `{"pad":%q}`, strings.Repeat("x", store.MaxPageBytes/3))
			at := time.Now().UTC().Truncate(time.Microsecond)
			var want []any
			for i := range 8 {
				id := fmt.Sprintf("p%d", i)
				want = append(want, id)
				require.NoError(t, st.AddPending(t.Context(), store.Pending{ID: id, Org: org, Collection: delegation.CollectionTag, RKey: "a",
					Record: record, CommittedBy: org + "-m", CreatedAt: at.Add(time.Duration(i/5) * time.Second)}))
			}
			got, _, pages := h.pages("/orgs/"+org+"/pending", org, "pending")
			var ids []any
			for _, p := range got {
				ids = append(ids, p.(map[string]any)["id"])
			}
			assert.Equal(t, want, ids)
			assert.Greater(t, pages, 1)
			status, _ := h.do(http.MethodGet, "/orgs/"+org+"/pending?after=nonsense", org, nil)
			assert.Equal(t, http.StatusBadRequest, status)
		})
	}
}

// What a member wrote is read to its end over pages, without revoking it first.
func TestRevokeAuthoredBy_Pages(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			const n = 6
			h.fleet(org)
			f := &flood{t: t, s: &Server{repo: h.repo}, by: org + "-by"}
			f.roles(org, org+"-m", n, store.MaxPageBytes/4)
			uris, after, pages := map[any]bool{}, any(0), 0
			for after != nil {
				status, body := h.do(http.MethodPost, "/orgs/"+org+"/revoke-authored-by", org, map[string]any{"member": org + "-by", "since": "2020-01-01T00:00:00Z", "after": after})
				require.Equal(t, http.StatusOK, status, body)
				for _, r := range body["records"].([]any) {
					uris[r.(map[string]any)["uri"]] = true
				}
				after = body["next"]
				pages++
				require.LessOrEqual(t, pages, n+2)
			}
			assert.Len(t, uris, n+1, "the roles, and the tag that they are over")
			assert.Greater(t, pages, 1)
		})
	}
}

// A list says for each record whether its reader may see it. That takes reads, and a
// list on which they are more than one request's goes on all the same: writes that
// wait, for who may approve them, and records over cars that left the tag that the
// reader's role is over.
func TestLists_JudgeEachRecord(t *testing.T) {
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			usual := requestBudget
			defer func() { requestBudget = usual }()
			h := newHost(t, st)
			org := newOrgDID()
			h.fleet(org)
			h.clock = day(9)
			tag, boss, reader, clerk := "at://"+org+"/"+delegation.CollectionTag+"/fleet", org+"-boss", org+"-reader", org+"-clerk"
			h.versions(org, delegation.CollectionTag, "fleet", 1, []byte(`{"name":"fleet"}`))
			for range 4 {
				h.grantRole(org, roleRecord(org, boss, delegation.Covers{Inherit: true}, "delegation:create", "telemetry:read"))
			}
			h.grantRole(org, roleRecord(org, reader, delegation.Covers{Tag: tag}, delegation.AbilityOrgRead, "delegation:create"))
			const n = 30
			f := &flood{t: t, s: &Server{repo: h.repo}, by: clerk}
			for i := range n {
				car := fmt.Sprintf("did:dimo:c%03d", i)
				m := delegation.MembershipRecord{Tag: tag, Vehicle: car, JoinedAt: day(1)}
				if i < n-1 {
					m.LeftAt = tp(day(2))
				}
				data, err := json.Marshal(m)
				require.NoError(t, err)
				h.versions(org, delegation.CollectionTagMembership, fmt.Sprintf("m%03d", i), 1, data)
				rec := delegation.Record{Abilities: []string{"telemetry:read"}, Covers: delegation.Covers{Vehicle: car}}
				uri := f.grant(org, renter, fmt.Sprintf("a%03d", i), rec)
				rec.Type, rec.From, rec.To, rec.CreatedAt, rec.Redelegate = delegation.TypeDelegation, org, renter, day(1), noRedelegation
				require.NoError(t, st.AddPending(t.Context(), store.Pending{ID: fmt.Sprintf("p%03d", i), Org: org, Collection: delegation.CollectionDelegation,
					RKey: "k", Record: policy(t, &rec), CommittedBy: clerk, CreatedAt: day(2), Reasons: []string{uri}}))
			}
			requestBudget.Histories, requestBudget.Bytes = n/2, 60<<10

			status, body := h.do(http.MethodGet, "/orgs/"+org+"/pending", boss, nil)
			require.Equal(t, http.StatusOK, status, body)
			assert.Len(t, body["pending"], n)
			status, body = h.do(http.MethodGet, "/orgs/"+org+"/"+delegation.CollectionDelegation, reader, nil)
			require.Equal(t, http.StatusOK, status, body)
			assert.Len(t, body["records"], 1, "the last car's")
			status, body = h.do(http.MethodPost, "/orgs/"+org+"/revoke-authored-by", reader, map[string]any{"member": clerk, "since": "2020-01-01T00:00:00Z"})
			require.Equal(t, http.StatusOK, status, body)
			assert.Len(t, body["records"], 1)
		})
	}
}

// One caller has a part of the memory only, however slowly it reads the answers, and
// what issuers ask and what takes something away has its own.
func TestMemory_Parts(t *testing.T) {
	m := newMemories()
	h := newHost(t, store.NewMemoryStore(), func(o *Options) { o.memories = &m })
	one, other := newOrgDID(), newOrgDID()
	for _, org := range []string{one, other} {
		h.stored(org, org+"-m", 3, store.MaxPageBytes/4)
	}
	list := func(org string) string { return "/orgs/" + org + "/" + delegation.CollectionRole }
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = h.app.Listener(l) }()
	t.Cleanup(func() { _ = h.app.ShutdownWithTimeout(time.Second) })
	slow := func(as string) {
		c, err := net.Dial("tcp", l.Addr().String())
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		require.NoError(t, c.(*net.TCPConn).SetReadBuffer(1<<10))
		req := httptest.NewRequest(http.MethodGet, list(as), nil)
		require.NoError(t, h.issuer.present(req, h.issuer.identity(t, as)))
		require.NoError(t, req.Write(c))
		_, err = c.Read(make([]byte, 1)) // it is answered
		require.NoError(t, err)
	}
	for range 12 {
		slow(one)
	}
	status, body := h.do(http.MethodGet, list(one), one, nil)
	assert.Equal(t, http.StatusServiceUnavailable, status, "its part is taken")
	assert.Equal(t, "busy", body["code"])
	status, _ = h.do(http.MethodGet, list(other), other, nil)
	assert.Equal(t, http.StatusOK, status)

	for range 12 {
		slow(other)
	}
	third := newOrgDID()
	h.stored(third, third+"-m", 3, store.MaxPageBytes/4)
	(&flood{t: t, s: &Server{repo: h.repo}, by: third + "-by"}).roles(third, third+"-x", 3, store.MaxPageBytes/4)
	var written []string
	for i := range 3 {
		written = append(written, fmt.Sprintf("at://%s/%s/%s-x%d", third, delegation.CollectionRole, third, i))
	}
	status, _ = h.do(http.MethodGet, list(third), third, nil)
	require.Equal(t, http.StatusServiceUnavailable, status, "all of it is taken")
	status, body = h.do(http.MethodPost, "/authorize", dauthDID, AuthorizeRequest{AnyGrant: true, Caller: third + "-m", Vehicle: carOf(third), Abilities: []string{"telemetry:read"}})
	assert.NotEqual(t, http.StatusServiceUnavailable, status, body)

	// Another org's large revocation goes through too, though somebody has as much of
	// that part as one may have.
	revoke := "/orgs/" + third + "/revoke-authored-by"
	req := map[string]any{"member": third + "-by", "since": "2020-01-01T00:00:00Z"}
	status, _ = h.do(http.MethodPost, revoke, third, req)
	require.Equal(t, http.StatusServiceUnavailable, status, "a listing is none")
	req["uris"] = written
	require.Zero(t, m.revoke.Large%m.revoke.Each)
	require.GreaterOrEqual(t, m.revoke.Large, 2*m.revoke.Each)
	held := requestBudget
	held.Memory = m.revoke
	ctx := store.WithBudget(t.Context(), &held)
	store.SetCaller(ctx, one)
	for range 6 {
		_, err := h.repo.Get(ctx, one, delegation.CollectionRole, one+"-m0")
		require.NoError(t, err)
	}
	status, body = h.do(http.MethodPost, revoke, third, req)
	require.Equal(t, http.StatusOK, status, body)
	assert.Len(t, body["revoked"], 3)
	rest := store.Budget{Bytes: 100 << 20, Memory: m.rest}
	for ctx := store.WithBudget(t.Context(), &rest); err == nil; {
		_, err = h.repo.Get(ctx, one, delegation.CollectionRole, one+"-m0")
	}
	require.ErrorIs(t, err, store.ErrBusy)
	status, body = h.do(http.MethodDelete, list(third)+"/"+third+"-m0", third, nil)
	assert.Equal(t, http.StatusOK, status, body)
}

// gated is a store that keeps whoever reads a large record first, once.
type gated struct {
	*store.MemoryStore
	taken         atomic.Bool
	reached, open chan struct{}
}

func (g *gated) Current(ctx context.Context, org, collection, rkey string) (*store.Stored, error) {
	st, err := g.MemoryStore.Current(ctx, org, collection, rkey)
	if err == nil && len(st.Record) > store.MaxPageBytes/2 && g.taken.CompareAndSwap(false, true) {
		close(g.reached)
		<-g.open
	}
	return st, err
}

// A registered node has one part, whichever of its DIDs asks, and another node has
// its own, though the DID of its dauth is the same.
func TestMemory_NodesPart(t *testing.T) {
	g := &gated{reached: make(chan struct{}), open: make(chan struct{})}
	m := newMemories()
	m.authorize = &store.Memory{All: 100 << 20, Large: 100 << 20, Each: 3 * store.MaxPageBytes / 2}
	dids := []string{store.SharedIssuerDID, "did:dimo:a", "did:dimo:b"}
	h := newRegistryHost(t, []store.IssuerRegistration{nodeReg("n1", dids[1:]...), nodeReg("n2")}, func(o *Options) {
		g.MemoryStore = o.Repo.Store.(*store.MemoryStore)
		o.Repo.Store, o.memories = g, &m
		booking := agreement.CommitPolicy()
		o.Policies = Policies{booking.Name: booking}
	})
	n1, n2 := h.serveNode("n1"), h.serveNode("n2")
	org := newOrgDID()
	h.fleet(org)
	f := &flood{t: t, s: &Server{repo: h.repo}, car: carOf(org)}
	uri := f.grant(org, renter, "large", delegation.Record{Abilities: []string{"telemetry:read", "telemetry:" + strings.Repeat("x", store.MaxPageBytes)}})
	ask := func(token string) int {
		status, _, err := h.send(http.MethodPost, "/authorize", token, AuthorizeRequest{URI: uri, Caller: renter, Vehicle: carOf(org), Abilities: []string{"telemetry:read"}})
		assert.NoError(t, err)
		return status
	}
	tokens := make([]string, len(dids))
	for i, did := range dids {
		tokens[i] = n1.identity(t, did)
	}
	of2 := n2.identity(t, dids[0])
	done := make(chan int, 1)
	go func() { done <- ask(tokens[0]) }()
	<-g.reached
	for i, token := range tokens {
		assert.Equal(t, http.StatusServiceUnavailable, ask(token), dids[i])
	}
	assert.NotEqual(t, http.StatusServiceUnavailable, ask(of2), "the same DID, of another node")
	close(g.open)
	assert.NotEqual(t, http.StatusServiceUnavailable, <-done)
	assert.NotEqual(t, http.StatusServiceUnavailable, ask(tokens[1]))
}

// The route decides which part a question takes, not how its path is written.
func TestMemory_EveryFormOfAuthorize(t *testing.T) {
	for _, path := range []string{"/authorize", "/authorize/", "/Authorize"} {
		m := newMemories()
		m.authorize = &store.Memory{All: 1, Large: 1}
		h := newHost(t, store.NewMemoryStore(), func(o *Options) { o.memories = &m })
		org := newOrgDID()
		h.stored(org, org+"-m", 3, 1000)
		ask := AuthorizeRequest{AnyGrant: true, Caller: org + "-m", Vehicle: carOf(org), Abilities: []string{"telemetry:read"}}
		status, body := h.do(http.MethodPost, path, dauthDID, ask)
		assert.Equal(t, http.StatusInternalServerError, status, "%s: %v", path, body)
		m.authorize.All, m.authorize.Large = 1<<20, 1<<20
		status, body = h.do(http.MethodPost, path, dauthDID, ask)
		assert.Equal(t, http.StatusOK, status, "%s: %v", path, body)
	}
}

// An issuer of this host's own asks for everybody, so no limit of one caller is its.
func TestMemory_IssuerAsksForAll(t *testing.T) {
	m := newMemories()
	m.authorize.Each = 1
	h := newHost(t, store.NewMemoryStore(), func(o *Options) { o.memories = &m })
	org := newOrgDID()
	h.stored(org, org+"-m", 3, 1000)
	ask := AuthorizeRequest{AnyGrant: true, Caller: org + "-m", Vehicle: carOf(org), Abilities: []string{"telemetry:read"}}
	status, body := h.do(http.MethodPost, "/authorize", dauthDID, ask)
	assert.Equal(t, http.StatusOK, status, body)
}

// What gives less of a grant, and the end of a custody leg and of a membership, counts
// to what revokes.
func TestMemory_EndsRevoke(t *testing.T) {
	m := newMemories()
	m.rest = &store.Memory{All: store.SmallRequest / 2, Large: 1}
	h := newHost(t, store.NewMemoryStore(), func(o *Options) { o.memories = &m })
	org := newOrgDID()
	h.fleet(org)
	h.clock = day(9)
	tag := "at://" + org + "/" + delegation.CollectionTag + "/fleet"
	h.versions(org, delegation.CollectionTag, "fleet", 1, []byte(`{"name":"fleet"}`))
	held := store.Budget{Bytes: store.SmallRequest, Memory: m.rest}
	ctx, err := store.WithBudget(t.Context(), &held), error(nil)
	for err == nil {
		_, err = h.repo.Get(ctx, org, delegation.CollectionTag, "fleet")
	}
	require.ErrorIs(t, err, store.ErrBusy)
	put := func(collection string, record any) int {
		status, _ := h.do(http.MethodPut, "/orgs/"+org+"/"+collection+"/key", org, record)
		return status
	}
	leg, member := delegation.CustodyPeriod{Vehicle: carOf(org), Holder: renter, From: day(1)}, delegation.MembershipRecord{Tag: tag, Vehicle: carOf(org), JoinedAt: day(1)}
	h.versions(org, delegation.CollectionCustody, "key", 1, []byte(fmt.Sprintf(`{"vehicle":%q,"holder":%q,"from":"2026-01-01T00:00:00Z"}`, leg.Vehicle, leg.Holder)))
	h.versions(org, delegation.CollectionTagMembership, "key", 1, []byte(fmt.Sprintf(`{"tag":%q,"vehicle":%q,"joinedAt":"2026-01-01T00:00:00Z"}`, tag, member.Vehicle)))
	assert.Equal(t, http.StatusServiceUnavailable, put(delegation.CollectionCustody, leg))
	assert.Equal(t, http.StatusServiceUnavailable, put(delegation.CollectionTagMembership, member))
	leg.Until, member.LeftAt = tp(day(2)), tp(day(2))
	assert.Equal(t, http.StatusOK, put(delegation.CollectionCustody, leg))
	assert.Equal(t, http.StatusOK, put(delegation.CollectionTagMembership, member))

	rec := delegation.Record{Type: delegation.TypeDelegation, From: org, To: renter, Covers: delegation.Covers{Vehicle: carOf(org)}, Validity: span(1, 90),
		Abilities: []string{"telemetry:read"}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: day(1)}
	h.versions(org, delegation.CollectionDelegation, "key", 1, policy(t, &rec))
	rec.Validity.To = tp(day(95))
	assert.Equal(t, http.StatusServiceUnavailable, put(delegation.CollectionDelegation, policy(t, &rec)))
	rec.Validity.To = tp(day(50))
	assert.Equal(t, http.StatusOK, put(delegation.CollectionDelegation, policy(t, &rec)))
	assert.Equal(t, http.StatusServiceUnavailable, put(delegation.CollectionDelegation, policy(t, &rec)), "the same again")
}
