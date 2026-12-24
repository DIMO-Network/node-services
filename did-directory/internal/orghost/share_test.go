package orghost

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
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
			assert.Len(t, uris, n)
			assert.Greater(t, pages, 1)
		})
	}
}

// One caller has a part of the memory only, however slowly it reads the answers, and
// what issuers ask and what takes something away has its own.
func TestMemory_Parts(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	one, other := newOrgDID(), newOrgDID()
	for _, org := range []string{one, other} {
		h.stored(org, org+"-m", 3, store.MaxPageBytes/4)
	}
	(&flood{t: t, s: &Server{repo: h.repo}, by: one + "-by"}).roles(one, one+"-x", 3, store.MaxPageBytes/4)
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
	status, _ = h.do(http.MethodGet, list(third), third, nil)
	require.Equal(t, http.StatusServiceUnavailable, status, "all of it is taken")
	status, body = h.do(http.MethodPost, "/orgs/"+one+"/revoke-authored-by", one, map[string]any{"member": one + "-by", "since": "2020-01-01T00:00:00Z"})
	assert.Equal(t, http.StatusOK, status, body)
	assert.Len(t, body["records"], 3)
	status, body = h.do(http.MethodPost, "/authorize", dauthDID, AuthorizeRequest{AnyGrant: true, Caller: third + "-m", Vehicle: carOf(third), Abilities: []string{"telemetry:read"}})
	assert.NotEqual(t, http.StatusServiceUnavailable, status, body)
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
	assert.NotEqual(t, http.StatusServiceUnavailable, status, body)
}
