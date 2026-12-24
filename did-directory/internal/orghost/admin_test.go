package orghost

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ncDID is node-control, the one DID that may change the issuer registry.
const ncDID = "did:dimo:nc"

// registryHost is a host with an issuer registry, and the nodes a test
// registers there.
type registryHost struct {
	*host
	st     *store.MemoryStore // the registry's
	reg    *IssuerRegistry
	remote *remoteStub
}

// newRegistryHost builds a host whose registry holds regs.
func newRegistryHost(t *testing.T, regs []store.IssuerRegistration, opts ...func(*Options)) *registryHost {
	t.Helper()
	st := store.NewMemoryStore()
	for _, reg := range regs {
		_, err := st.PutIssuer(t.Context(), reg)
		require.NoError(t, err)
	}
	reg := NewIssuerRegistry(st, zerolog.Nop(), RegistryReloadInterval)
	require.NoError(t, reg.Reload(t.Context()))
	h := newHostWith(t, store.NewMemoryStore(), nil, append([]func(*Options){func(o *Options) {
		o.Registry, o.IssuerAdmins, o.StaticIssuer = reg, []string{ncDID}, "https://auth.test"
	}}, opts...)...)
	rh := &registryHost{host: h, st: st, reg: reg, remote: &remoteStub{}}
	h.auth.newRemoteFetch = rh.remote.newFetch
	h.auth.UseRegistry(reg)
	return rh
}

// nodeDauth is a customer node's dauth: its tokens carry its own iss, and are
// bound to the holder key the host helpers present proofs with.
type nodeDauth struct {
	*issuer
	iss string
}

// serveNode gives node a dauth whose keys the host can fetch.
func (h *registryHost) serveNode(node string) *nodeDauth {
	h.t.Helper()
	iss := newIssuer(h.t)
	iss.holder = h.issuer.holder
	reg := nodeReg(node)
	h.remote.serve(reg.JWKSURL, iss.jwks())
	return &nodeDauth{issuer: iss, iss: reg.DauthIssuer}
}

func (n *nodeDauth) identity(t *testing.T, did string) string {
	t.Helper()
	claims := n.claims(did, allScopes)
	claims["iss"] = n.iss
	return n.token(t, claims)
}

// probe calls /authorize over a delegation that does not exist: 404 not_found
// for a caller allowed to ask, 403 for anyone else.
func (h *host) probe(token string) (int, map[string]any) {
	h.t.Helper()
	status, body, err := h.send(http.MethodPost, "/authorize", token, AuthorizeRequest{
		URI: "at://did:dimo:nowhere/" + delegation.TypeDelegation + "/nothing", Caller: renter,
		Vehicle: carOf("did:dimo:nowhere"), Abilities: []string{"command:unlock"},
	})
	require.NoError(h.t, err)
	return status, body
}

// mayAuthorize asserts that token's caller may call /authorize.
func (h *host) mayAuthorize(token, why string) {
	h.t.Helper()
	status, body := h.probe(token)
	assert.Equal(h.t, http.StatusNotFound, status, "%s: %v", why, body)
	assert.Equal(h.t, "not_found", body["code"], why)
}

func TestAuthorize_RegisteredIssuerDIDMayCall(t *testing.T) {
	h := newRegistryHost(t, []store.IssuerRegistration{nodeReg("n1", din1DID)})
	n1 := h.serveNode("n1")
	h.mayAuthorize(n1.identity(t, din1DID), "the node's din")
	h.mayAuthorize(n1.identity(t, dauthDID), "the node's dauth")

	// DIMO's dauth signs in anyone who holds a DID's key, and a node holds its
	// din's: that token says nothing about which node is calling.
	status, body := h.probe(h.issuer.identity(t, din1DID))
	assert.Equal(t, http.StatusForbidden, status, "the node's din, signed in at DIMO")
	assert.Equal(t, "only a configured issuer may call /authorize", body["error"])
	h.mayAuthorize(h.issuer.identity(t, dauthDID), "DIMO's own dauth, whose DID the node's registration names too")
}

func TestServer_RegisteredTokenOnlyReachesAuthorize(t *testing.T) {
	h := newRegistryHost(t, []store.IssuerRegistration{nodeReg("n1", din1DID)})
	n1 := h.serveNode("n1")
	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/me/roles"},
		{http.MethodGet, "/me/delegations"},
		{http.MethodPost, "/orgs/" + din1DID},
		{http.MethodGet, "/orgs/" + din1DID},
		{http.MethodGet, "/orgs/did:dimo:org/commits"},
		{http.MethodPut, "/orgs/did:dimo:org/network.dimo.org.tag/fleet"},
		{http.MethodGet, "/parties/did:dimo:x"},
		{http.MethodPut, "/parties/did:dimo:x"},
	} {
		status, body, err := h.send(r.method, r.path, n1.identity(t, din1DID), map[string]any{"kind": "org"})
		require.NoError(t, err)
		assert.Equal(t, http.StatusForbidden, status, "%s %s: %v", r.method, r.path, body)
		assert.Equal(t, "issuer_scope", body["code"], "%s %s", r.method, r.path)
	}
}

// DIMO's own configuration works as it did, on a host with no registry and on
// one whose registry is empty.
func TestStaticConfig_Unchanged(t *testing.T) {
	for name, h := range map[string]*host{
		"no registry":    newHost(t, store.NewMemoryStore()),
		"empty registry": newRegistryHost(t, nil).host,
	} {
		t.Run(name, func(t *testing.T) {
			h.t = t
			h.mayAuthorize(h.issuer.identity(t, dauthDID), "the configured issuer")
			status, body := h.probe(h.issuer.identity(t, "did:dimo:alice"))
			assert.Equal(t, http.StatusForbidden, status, body)
			assert.Equal(t, "only a configured issuer may call /authorize", body["error"])
			status, body = h.do(http.MethodPut, "/parties/did:dimo:x", dimoDID, map[string]any{"kind": "org"})
			assert.Equal(t, http.StatusOK, status, body)

			h.auth.UseProofStore(store.NewMemoryProofs(0), 1, []string{dauthDID})
			for range 3 {
				h.mayAuthorize(h.issuer.identity(t, dauthDID), "configured issuers are unbounded")
			}
		})
	}
}

// raw sends a request with token, unauthenticated when it is "", and returns
// the body as sent.
func (h *host) raw(method, path, token, body string) (int, string) {
	h.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		require.NoError(h.t, h.issuer.present(req, token))
	}
	resp, err := h.app.Test(req, -1)
	require.NoError(h.t, err)
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	require.NoError(h.t, err)
	return resp.StatusCode, string(out)
}

// publishAlias makes didStr's document name these aliases.
func (d *fakeDirectory) publishAlias(didStr string, aliases ...string) {
	d.publishDoc(didStr)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.docs[didStr].AlsoKnownAs = aliases
}

// makeDIDs publishes reg's DIDs as a node's create makes them: each is known as
// a service beside the node's dauth.
func (h *host) makeDIDs(reg store.IssuerRegistration) {
	h.t.Helper()
	issuer, err := url.Parse(reg.DauthIssuer)
	require.NoError(h.t, err)
	for _, d := range reg.IssuerDIDs {
		if d != store.SharedIssuerDID {
			h.directory.publishAlias(d, strings.Replace(issuer.Hostname(), "dauth.", "service.", 1))
		}
	}
}

// nc mints node-control's token: one with both scopes serves every admin route.
func (h *host) nc() string { return h.issuer.scoped(h.t, ncDID, "read write") }

func (h *host) putReg(token string, reg store.IssuerRegistration) (int, map[string]any) {
	h.t.Helper()
	status, body, err := h.send(http.MethodPut, "/admin/issuers/"+reg.NodeID, token,
		map[string]any{"dauthIssuer": reg.DauthIssuer, "jwksURL": reg.JWKSURL, "issuerDIDs": reg.IssuerDIDs})
	require.NoError(h.t, err)
	return status, body
}

// listed returns the node ids GET /admin/issuers answers, in its order.
func (h *host) listed() []string {
	h.t.Helper()
	status, raw := h.raw(http.MethodGet, "/admin/issuers", h.nc(), "")
	require.Equal(h.t, http.StatusOK, status, raw)
	var regs []store.IssuerRegistration
	require.NoError(h.t, json.Unmarshal([]byte(raw), &regs))
	ids := []string{}
	for _, r := range regs {
		ids = append(ids, r.NodeID)
	}
	return ids
}

// audits returns the issuer registry's audit lines.
func (l *lockedBuffer) audits(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range l.lines(t) {
		if line["audit"] == "issuer_registry" {
			out = append(out, line)
		}
	}
	return out
}

func logTo(buf *lockedBuffer) func(*Options) {
	return func(o *Options) { o.Log = zerolog.New(buf) }
}

func TestAdminIssuers_PutAndDelete(t *testing.T) {
	h := newRegistryHost(t, []store.IssuerRegistration{nodeReg("n1", din1DID)})
	n2 := h.serveNode("n2")
	reg := nodeReg("n2", "did:dimo:din2", "did:dimo:vt2")
	h.makeDIDs(reg)
	status, body := h.putReg(h.nc(), reg)
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, "n2", body["nodeId"])
	assert.Equal(t, reg.DauthIssuer, body["dauthIssuer"])
	assert.Equal(t, reg.JWKSURL, body["jwksURL"])
	assert.Equal(t, []any{"did:dimo:dauth", "did:dimo:din2", "did:dimo:vt2"}, body["issuerDIDs"])
	assert.Equal(t, ncDID, body["updatedBy"])
	at, err := time.Parse(time.RFC3339Nano, body["updatedAt"].(string))
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), at, time.Minute)

	got, ok := h.reg.Lookup(reg.DauthIssuer)
	require.True(t, ok, "without waiting for a reload")
	assert.Equal(t, "n2", got.NodeID)
	assert.True(t, at.Equal(got.UpdatedAt), "the answer is what was stored")
	h.mayAuthorize(n2.identity(t, "did:dimo:vt2"), "a node just registered")

	for range 2 {
		status, raw := h.raw(http.MethodDelete, "/admin/issuers/n2", h.nc(), "")
		assert.Equal(t, http.StatusNoContent, status, raw)
	}
	status, body = h.probe(n2.identity(t, "did:dimo:vt2"))
	assert.Equal(t, http.StatusUnauthorized, status, body)
}

// The path names the node; a nodeId in the body changes nothing.
func TestAdminIssuers_PathNamesTheNode(t *testing.T) {
	h := newRegistryHost(t, nil)
	reg := nodeReg("n2", "did:dimo:din2")
	h.makeDIDs(reg)
	reg.NodeID, reg.UpdatedBy = "n9", "did:dimo:mallory"
	data, err := json.Marshal(reg)
	require.NoError(t, err)
	status, raw := h.raw(http.MethodPut, "/admin/issuers/n2", h.nc(), string(data))
	require.Equal(t, http.StatusOK, status, raw)
	assert.Equal(t, []string{"n2"}, h.listed())
	assert.Contains(t, raw, `"updatedBy":"did:dimo:nc"`)
}

func TestAdminIssuers_List(t *testing.T) {
	h := newRegistryHost(t, []store.IssuerRegistration{nodeReg("n1", din1DID)})
	h.makeDIDs(nodeReg("n2", "did:dimo:din2"))
	status, body := h.putReg(h.nc(), nodeReg("n2", "did:dimo:din2"))
	require.Equal(t, http.StatusOK, status, body)

	status, raw := h.raw(http.MethodGet, "/admin/issuers", h.issuer.scoped(t, ncDID, "read"), "")
	require.Equal(t, http.StatusOK, status, raw)
	var regs []map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &regs))
	require.Len(t, regs, 2)
	for i, id := range []string{"n1", "n2"} {
		assert.Equal(t, id, regs[i]["nodeId"])
		for _, field := range []string{"dauthIssuer", "jwksURL", "issuerDIDs", "updatedBy", "updatedAt"} {
			assert.NotEmpty(t, regs[i][field], field)
		}
	}

	status, raw = h.raw(http.MethodGet, "/admin/issuers", h.issuer.identity(t, dimoDID), "")
	assert.Equal(t, http.StatusForbidden, status, raw)
	status, raw = h.raw(http.MethodGet, "/admin/issuers", "", "")
	assert.Equal(t, http.StatusUnauthorized, status, raw)

	for _, id := range []string{"n1", "n2"} {
		status, raw = h.raw(http.MethodDelete, "/admin/issuers/"+id, h.nc(), "")
		require.Equal(t, http.StatusNoContent, status, raw)
	}
	status, raw = h.raw(http.MethodGet, "/admin/issuers", h.nc(), "")
	assert.Equal(t, http.StatusOK, status)
	assert.Equal(t, "[]", raw)
}

func TestAdminIssuers_OnlyIssuerAdmins(t *testing.T) {
	h := newRegistryHost(t, []store.IssuerRegistration{nodeReg("n1", din1DID)})
	data, err := json.Marshal(nodeReg("n2", "did:dimo:din2"))
	require.NoError(t, err)
	for _, did := range []string{dimoDID, dauthDID, "did:dimo:alice"} {
		for _, r := range [][2]string{{http.MethodPut, "/admin/issuers/n2"}, {http.MethodDelete, "/admin/issuers/n1"}, {http.MethodGet, "/admin/issuers"}} {
			status, raw := h.raw(r[0], r[1], h.issuer.identity(t, did), string(data))
			assert.Equal(t, http.StatusForbidden, status, "%s %s: %s", did, r[0], raw)
			assert.Contains(t, raw, "only a configured issuer admin", "%s %s", did, r[0])
		}
	}
	for _, m := range []string{http.MethodPut, http.MethodDelete} {
		status, raw := h.raw(m, "/admin/issuers/n1", h.issuer.scoped(t, ncDID, "read"), string(data))
		assert.Equal(t, http.StatusForbidden, status)
		assert.Contains(t, raw, "insufficient_scope")
		status, raw = h.raw(m, "/admin/issuers/n1", "", string(data))
		assert.Equal(t, http.StatusUnauthorized, status, raw)
	}
	assert.Equal(t, []string{"n1"}, h.listed(), "nothing changed")

	// An issuer admin is not a party admin.
	status, body := h.do(http.MethodPut, "/parties/did:dimo:x", ncDID, map[string]any{"kind": "org"})
	assert.Equal(t, http.StatusForbidden, status, body)
}

// A customer node cannot register, or read, anything: not even as a DID it may
// assert.
func TestAdminIssuers_RegisteredTokenRefused(t *testing.T) {
	h := newRegistryHost(t, []store.IssuerRegistration{nodeReg("n1", din1DID)})
	n1 := h.serveNode("n1")
	status, body := h.putReg(n1.identity(t, din1DID), nodeReg("n2", "did:dimo:din2"))
	assert.Equal(t, http.StatusForbidden, status, body)
	assert.Equal(t, "issuer_scope", body["code"])
	status, body, err := h.send(http.MethodGet, "/admin/issuers", n1.identity(t, din1DID), nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusForbidden, status, body)
	assert.Equal(t, "issuer_scope", body["code"])
}

func TestAdminIssuers_Validation(t *testing.T) {
	var buf lockedBuffer
	const feedDID = "did:dimo:feed"
	h := newRegistryHost(t, nil, logTo(&buf), func(o *Options) { o.FeedReaders = []string{feedDID} })
	bad := map[string]func(r *store.IssuerRegistration){
		"node id":         func(r *store.IssuerRegistration) { r.NodeID = "N2" },
		"http issuer":     func(r *store.IssuerRegistration) { r.DauthIssuer = "http://dauth.n2.example/signin" },
		"trailing slash":  func(r *store.IssuerRegistration) { r.DauthIssuer += "/" },
		"upper case host": func(r *store.IssuerRegistration) { r.DauthIssuer = "https://DAUTH.n2.example/signin" },
		"default port":    func(r *store.IssuerRegistration) { r.DauthIssuer = "https://dauth.n2.example:443/signin" },
		"the static host": func(r *store.IssuerRegistration) {
			r.DauthIssuer, r.JWKSURL = "https://auth.test/x", "https://auth.test/x/keys"
		},
		"JWKS elsewhere": func(r *store.IssuerRegistration) { r.JWKSURL = "https://evil.example/signin/keys" },
		"JWKS query":     func(r *store.IssuerRegistration) { r.JWKSURL += "?x=1" },
		"no DIDs":        func(r *store.IssuerRegistration) { r.IssuerDIDs = nil },
		"too many DIDs": func(r *store.IssuerRegistration) {
			r.IssuerDIDs = []string{"did:a:1", "did:a:2", "did:a:3", "did:a:4", "did:a:5"}
		},
		"a DID twice":         func(r *store.IssuerRegistration) { r.IssuerDIDs = []string{"did:a:1", "did:a:1"} },
		"not a DID":           func(r *store.IssuerRegistration) { r.IssuerDIDs = []string{"din2"} },
		"a party admin's DID": func(r *store.IssuerRegistration) { r.IssuerDIDs = []string{dimoDID} },
		"an issuer admin's":   func(r *store.IssuerRegistration) { r.IssuerDIDs = []string{ncDID} },
		"a feed reader's":     func(r *store.IssuerRegistration) { r.IssuerDIDs = []string{feedDID} },
	}
	for name, mutate := range bad {
		reg := nodeReg("n2", "did:dimo:din2")
		mutate(&reg)
		status, body := h.putReg(h.nc(), reg)
		assert.Equal(t, http.StatusBadRequest, status, "%s: %v", name, body)
	}
	status, raw := h.raw(http.MethodPut, "/admin/issuers/n2", h.nc(), "{")
	assert.Equal(t, http.StatusBadRequest, status, raw)
	assert.Empty(t, h.listed())
	audits := buf.audits(t)
	assert.Len(t, audits, len(bad)+1, "each refusal is logged")
	for _, l := range audits {
		assert.Equal(t, "put_refused", l["action"])
		assert.Equal(t, "warn", l["level"])
		assert.Equal(t, "invalid", l["code"])
	}

	status, raw = h.raw(http.MethodDelete, "/admin/issuers/N2", h.nc(), "")
	assert.Equal(t, http.StatusBadRequest, status, raw)
}

func TestAdminIssuers_IssuerTakenIs409(t *testing.T) {
	h := newRegistryHost(t, []store.IssuerRegistration{nodeReg("n2", "did:dimo:din2")})
	n3 := nodeReg("n2", "did:dimo:din3")
	h.makeDIDs(n3)
	n3.NodeID = "n3"
	status, body := h.putReg(h.nc(), n3)
	assert.Equal(t, http.StatusConflict, status, body)
	assert.Equal(t, "issuer_taken", body["code"])
	assert.Equal(t, []string{"n2"}, h.listed())
}

// A node that reports somebody else's DID as its own is refused, and the
// attempt is on record.
func TestAdminIssuers_DIDTakenIs409(t *testing.T) {
	var buf lockedBuffer
	const dimoDin = "did:dimo:dimo-din"
	h := newRegistryHost(t, []store.IssuerRegistration{nodeReg("n1", din1DID)}, logTo(&buf),
		func(o *Options) { o.Issuers = []string{dauthDID, dimoDin} })
	for _, taken := range []string{din1DID, dimoDin} {
		h.makeDIDs(nodeReg("n3", taken)) // whoever has its key may say so
		status, body := h.putReg(h.nc(), nodeReg("n3", taken))
		assert.Equal(t, http.StatusConflict, status, body)
		assert.Equal(t, "did_taken", body["code"])
		assert.Contains(t, body["error"], taken)
	}
	assert.Equal(t, []string{"n1"}, h.listed())
	audits := buf.audits(t)
	require.Len(t, audits, 2)
	for _, l := range audits {
		assert.Equal(t, "put_refused", l["action"])
		assert.Equal(t, "did_taken", l["code"])
		assert.Equal(t, "n3", l["node"])
		assert.Equal(t, ncDID, l["by"])
	}
	h.makeDIDs(nodeReg("n3", "did:dimo:din3"))
	status, body := h.putReg(h.nc(), nodeReg("n3", "did:dimo:din3"))
	assert.Equal(t, http.StatusOK, status, "the dauth DID is shared, though it is configured here too: %v", body)
}

// A DID says itself which node it is for: its document has an alias beside the
// node's dauth, and only the DID's key can write that. Until it does, the node is
// not registered, and the next try may succeed.
func TestAdminIssuers_DIDNamesItsNode(t *testing.T) {
	const din, vt = "did:dimo:din2", "did:dimo:vt2"
	reg := nodeReg("n2", din, vt) // https://dauth.n2.example/signin
	for name, tc := range map[string]struct {
		aliases []string
		ok      bool
	}{
		"beside the dauth":          {[]string{"din.n2.example"}, true},
		"among others":              {[]string{"at://handle.example", "din.n2.example"}, true},
		"any one label":             {[]string{"evildauth.n2.example"}, true}, // still n2's name, and the DID's own word
		"none":                      {nil, false},
		"another node's":            {[]string{"din.n1.example"}, false},
		"the same last letters":     {[]string{"din.xn2.example"}, false},
		"the node's host itself":    {[]string{"n2.example"}, false},
		"further down":              {[]string{"a.din.n2.example"}, false},
		"an empty label":            {[]string{".n2.example"}, false},
		"upper case":                {[]string{"DIN.N2.EXAMPLE"}, false},
		"a scheme":                  {[]string{"https://din.n2.example"}, false},
		"a port":                    {[]string{"din.n2.example:443"}, false},
		"a path":                    {[]string{"din.n2.example/"}, false},
		"the root":                  {[]string{"din.n2.example."}, false},
		"the host inside a longer":  {[]string{"din.n2.example.evil.example"}, false},
		"all of them in one string": {[]string{"din.n1.example,din.n2.example"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			var buf lockedBuffer
			h := newRegistryHost(t, nil, logTo(&buf))
			h.directory.publishAlias(vt, "vt.n2.example")
			h.directory.publishAlias(din, tc.aliases...)
			status, body := h.putReg(h.nc(), reg)
			if tc.ok {
				assert.Equal(t, http.StatusOK, status, body)
				return
			}
			assert.Equal(t, http.StatusBadRequest, status, body)
			assert.Equal(t, "did_unnamed", body["code"])
			assert.Contains(t, body["error"], din)
			assert.Contains(t, body["error"], "n2.example")
			assert.Empty(t, h.listed())
			audits := buf.audits(t)
			require.Len(t, audits, 1)
			assert.Equal(t, "put_refused", audits[0]["action"])
			assert.Equal(t, "did_unnamed", audits[0]["code"])

			h.directory.publishAlias(din, "din.n2.example")
			status, body = h.putReg(h.nc(), reg)
			assert.Equal(t, http.StatusOK, status, "nothing is remembered: %v", body)
		})
	}
}

// An issuer without a domain has nothing beside it.
func TestAdminIssuers_IssuerWithoutADomain(t *testing.T) {
	h := newRegistryHost(t, nil)
	reg := nodeReg("n2", "did:dimo:din2")
	reg.DauthIssuer, reg.JWKSURL = "https://dauth/signin", "https://dauth/signin/keys"
	h.directory.publishAlias("did:dimo:din2", "din", "din.", "")
	status, body := h.putReg(h.nc(), reg)
	assert.Equal(t, http.StatusBadRequest, status, body)
	assert.Equal(t, "did_unnamed", body["code"])
}

// Whoever is first gets nothing by it: the DID's document decides.
func TestAdminIssuers_DIDOfANodeNotRegisteredYet(t *testing.T) {
	h := newRegistryHost(t, nil)
	h.makeDIDs(nodeReg("n2", "did:dimo:din2"))
	status, body := h.putReg(h.nc(), nodeReg("n1", "did:dimo:din2"))
	assert.Equal(t, http.StatusBadRequest, status, body)
	status, body = h.putReg(h.nc(), nodeReg("n2", "did:dimo:din2"))
	assert.Equal(t, http.StatusOK, status, body)
}

// A registration that is sent again, as each is every day, stands whatever has
// become of the documents. A DID that is new to the node, or a node that is on
// another host now, is checked.
func TestAdminIssuers_DocumentsAreReadOnce(t *testing.T) {
	h := newRegistryHost(t, nil)
	reg := nodeReg("n2", "did:dimo:din2")
	h.makeDIDs(reg)
	status, body := h.putReg(h.nc(), reg)
	require.Equal(t, http.StatusOK, status, body)

	h.directory.publishAlias("did:dimo:din2")
	h.directory.resolveErr = errors.New("the directory is away")
	status, body = h.putReg(h.nc(), reg)
	assert.Equal(t, http.StatusOK, status, "the same again: %v", body)
	h.directory.resolveErr = nil

	more := nodeReg("n2", "did:dimo:din2", "did:dimo:vt2")
	h.directory.publishAlias("did:dimo:vt2", "vt.n1.example")
	status, body = h.putReg(h.nc(), more)
	assert.Equal(t, http.StatusBadRequest, status, body)
	assert.Contains(t, body["error"], "did:dimo:vt2")
	h.directory.publishAlias("did:dimo:vt2", "vt.n2.example")
	status, body = h.putReg(h.nc(), more)
	assert.Equal(t, http.StatusOK, status, "a service that an upgrade added: %v", body)

	moved := nodeReg("n3", "did:dimo:din2")
	moved.NodeID = "n2"
	status, body = h.putReg(h.nc(), moved)
	assert.Equal(t, http.StatusBadRequest, status, "n2 on another host: %v", body)

	require.NoError(t, h.reg.Reload(t.Context()))
	_, err := h.st.DeleteIssuer(t.Context(), "n2")
	require.NoError(t, err)
	require.NoError(t, h.reg.Reload(t.Context()))
	status, body = h.putReg(h.nc(), reg)
	assert.Equal(t, http.StatusBadRequest, status, "once it is gone, it is new again: %v", body)
}

// A directory that doesn't answer is no verdict on the node.
func TestAdminIssuers_DirectoryAway(t *testing.T) {
	reg := nodeReg("n2", "did:dimo:din2")
	for name, tc := range map[string]struct {
		err    error
		status int
		code   string
	}{
		"away":            {errors.New("connection refused"), http.StatusServiceUnavailable, "temporarily_unavailable"},
		"an error of its": {&client.StatusError{Status: http.StatusInternalServerError}, http.StatusServiceUnavailable, "temporarily_unavailable"},
		"too busy":        {&client.StatusError{Status: http.StatusTooManyRequests}, http.StatusServiceUnavailable, "temporarily_unavailable"},
		"no DID of its":   {&client.StatusError{Status: http.StatusBadRequest}, http.StatusBadRequest, "did_unnamed"},
		"not there":       {client.ErrNotFound, http.StatusBadRequest, "did_unnamed"},
		"deactivated":     {client.ErrGone, http.StatusBadRequest, "did_unnamed"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRegistryHost(t, nil)
			h.makeDIDs(reg)
			h.directory.resolveErr = tc.err
			status, body := h.putReg(h.nc(), reg)
			assert.Equal(t, tc.status, status, body)
			assert.Equal(t, tc.code, body["code"])
			assert.Empty(t, h.listed())
			h.directory.resolveErr = nil
			status, body = h.putReg(h.nc(), reg)
			assert.Equal(t, http.StatusOK, status, body)
		})
	}
}

func TestAdminIssuers_AuditLines(t *testing.T) {
	var buf lockedBuffer
	h := newRegistryHost(t, nil, logTo(&buf))
	reg := nodeReg("n2", "did:dimo:din2")
	h.makeDIDs(reg)
	first := reg.JWKSURL
	status, body := h.putReg(h.nc(), reg)
	require.Equal(t, http.StatusOK, status, body)
	reg.JWKSURL = reg.DauthIssuer + "/v2/keys"
	status, body = h.putReg(h.nc(), reg)
	require.Equal(t, http.StatusOK, status, body)
	for range 2 {
		status, raw := h.raw(http.MethodDelete, "/admin/issuers/n2", h.nc(), "")
		require.Equal(t, http.StatusNoContent, status, raw)
	}
	h.listed()

	audits := buf.audits(t)
	require.Len(t, audits, 3, "a delete of nothing and a list are not changes")
	for i, want := range []struct{ action, message, jwks string }{
		{"put", "issuer registered", first}, {"put", "issuer registered", reg.JWKSURL}, {"delete", "issuer removed", reg.JWKSURL},
	} {
		l := audits[i]
		assert.Equal(t, "info", l["level"])
		assert.Equal(t, want.action, l["action"])
		assert.Equal(t, want.message, l["message"])
		assert.Equal(t, want.jwks, l["jwks_url"])
		assert.Equal(t, "n2", l["node"])
		assert.Equal(t, ncDID, l["by"])
		assert.Equal(t, reg.DauthIssuer, l["dauth_issuer"])
		assert.Equal(t, []any{"did:dimo:dauth", "did:dimo:din2"}, l["issuer_dids"])
	}
	assert.NotContains(t, audits[0], "prev_jwks_url")
	assert.Equal(t, first, audits[1]["prev_jwks_url"])
	assert.Equal(t, reg.DauthIssuer, audits[1]["prev_dauth_issuer"])
	assert.Equal(t, []any{"did:dimo:dauth", "did:dimo:din2"}, audits[1]["prev_issuer_dids"])
}

func TestAdminIssuers_NotMountedWithoutRegistry(t *testing.T) {
	h := newHost(t, store.NewMemoryStore())
	for _, r := range [][2]string{{http.MethodPut, "/admin/issuers/n2"}, {http.MethodDelete, "/admin/issuers/n2"}, {http.MethodGet, "/admin/issuers"}} {
		status, raw := h.raw(r[0], r[1], h.issuer.identity(t, dimoDID), "{}")
		assert.Equal(t, http.StatusNotFound, status, raw)
	}
}

func TestAdminIssuers_ReadWriteTokenServesAll(t *testing.T) {
	h := newRegistryHost(t, nil)
	h.makeDIDs(nodeReg("n2", "did:dimo:din2"))
	token := h.nc()
	status, raw := h.raw(http.MethodGet, "/admin/issuers", token, "")
	assert.Equal(t, http.StatusOK, status, raw)
	status, body := h.putReg(token, nodeReg("n2", "did:dimo:din2"))
	assert.Equal(t, http.StatusOK, status, body)
	status, raw = h.raw(http.MethodDelete, "/admin/issuers/n2", token, "")
	assert.Equal(t, http.StatusNoContent, status, raw)
	status, raw = h.raw(http.MethodGet, "/admin/issuers", h.issuer.scoped(t, ncDID, "write"), "")
	assert.Equal(t, http.StatusForbidden, status)
	assert.Contains(t, raw, "insufficient_scope")
}

// A restored database brings back a retired node, whose customer still holds
// its dauth's keys. node-control's reconcile lists the registry and deletes
// what it does not want, and every replica then refuses the node.
func TestAdminIssuers_RestoreThenResync(t *testing.T) {
	var buf lockedBuffer
	a := newRegistryHost(t, []store.IssuerRegistration{nodeReg("n1", din1DID)}, logTo(&buf))
	n1, n9 := a.serveNode("n1"), a.serveNode("n9")
	// b is a second replica: a registry of its own over a's database. It signs
	// nobody in itself, so a's tokens and proofs are made for both.
	regB := NewIssuerRegistry(a.st, zerolog.Nop(), RegistryReloadInterval)
	b := newHostWith(t, store.NewMemoryStore(), nil, func(o *Options) { o.Registry = regB })
	b.auth.newRemoteFetch = a.remote.newFetch
	b.auth.UseRegistry(regB)

	// The restore writes the row behind the hosts' backs.
	_, err := a.st.PutIssuer(t.Context(), nodeReg("n9", "did:dimo:din9"))
	require.NoError(t, err)
	require.NoError(t, a.reg.Reload(t.Context()))
	require.NoError(t, regB.Reload(t.Context()))
	n9b := &nodeDauth{issuer: &issuer{key: n9.key, kid: n9.kid, holder: b.issuer.holder}, iss: n9.iss}
	n1b := &nodeDauth{issuer: &issuer{key: n1.key, kid: n1.kid, holder: b.issuer.holder}, iss: n1.iss}
	a.mayAuthorize(n9.identity(t, "did:dimo:din9"), "the window the reconcile closes")
	b.mayAuthorize(n9b.identity(t, "did:dimo:din9"), "on every replica")
	a.mayAuthorize(n1.identity(t, din1DID), "n1")

	token := a.nc()
	require.Equal(t, []string{"n1", "n9"}, a.listed())
	status, raw := a.raw(http.MethodDelete, "/admin/issuers/n9", token, "")
	require.Equal(t, http.StatusNoContent, status, raw)

	status, body := a.probe(n9.identity(t, "did:dimo:din9"))
	assert.Equal(t, http.StatusUnauthorized, status, body)
	b.mayAuthorize(n9b.identity(t, "did:dimo:din9"), "until b's next reload")
	require.NoError(t, regB.Reload(t.Context()))
	status, body = b.probe(n9b.identity(t, "did:dimo:din9"))
	assert.Equal(t, http.StatusUnauthorized, status, body)
	a.mayAuthorize(n1.identity(t, din1DID), "n1 throughout")
	b.mayAuthorize(n1b.identity(t, din1DID), "n1 throughout")

	audits := buf.audits(t)
	require.Len(t, audits, 1)
	assert.Equal(t, "delete", audits[0]["action"])
	assert.Equal(t, "n9", audits[0]["node"])
	assert.Equal(t, ncDID, audits[0]["by"])
}
