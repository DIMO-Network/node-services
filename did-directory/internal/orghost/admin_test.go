package orghost

import (
	"net/http"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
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
	h.mayAuthorize(h.issuer.identity(t, din1DID), "the node's din, signed in at DIMO")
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
