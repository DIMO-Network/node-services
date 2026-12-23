package orghost

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/agreement"
	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// longDID is a DID of exactly n bytes.
func longDID(n int) string { return "did:dimo:" + strings.Repeat("a", n-len("did:dimo:")) }

func manyAbilities(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("telemetry:%d", i)
	}
	return out
}

func TestAuthorizeRequest_Limits(t *testing.T) {
	valid := func() AuthorizeRequest {
		return AuthorizeRequest{Caller: renter, Vehicle: "did:dimo:car", Abilities: []string{"telemetry:read"}}
	}
	uri := func(n int) string {
		tail := "/" + delegation.CollectionDelegation + "/" + strings.Repeat("k", delegation.MaxRKeyLength)
		return "at://" + longDID(n-len("at://")-len(tail)) + tail
	}
	for name, c := range map[string]struct {
		mutate func(r *AuthorizeRequest, extra int)
		field  string
	}{
		"abilities":      {func(r *AuthorizeRequest, x int) { r.Abilities = manyAbilities(maxAuthorizeAbilities + x) }, "abilities"},
		"ability length": {func(r *AuthorizeRequest, x int) { r.Abilities = []string{strings.Repeat("a", maxAbilityLength+x)} }, "abilities[0]"},
		"caller":         {func(r *AuthorizeRequest, x int) { r.Caller = longDID(maxCallerLength + x) }, "caller"},
		"clientId":       {func(r *AuthorizeRequest, x int) { r.ClientID = longDID(maxCallerLength + x) }, "clientId"},
		"vehicle":        {func(r *AuthorizeRequest, x int) { r.Vehicle = longDID(maxDIDLength + x) }, "vehicle"},
		"uri":            {func(r *AuthorizeRequest, x int) { r.URI = uri(maxURILength + x) }, "uri"},
	} {
		at, over := valid(), valid()
		c.mutate(&at, 0)
		c.mutate(&over, 1)
		assert.NoError(t, at.validate(), name)
		err := over.validate()
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), c.field, name)
		assert.Contains(t, err.Error(), "at most", name)
		assert.Less(t, len(err.Error()), 200, "%s: the refusal does not repeat what it refuses", name)
	}

	// A request at every limit fits the body limit.
	r := valid()
	r.URI, r.Caller, r.ClientID, r.Vehicle = uri(maxURILength), longDID(maxCallerLength), longDID(maxCallerLength), longDID(maxDIDLength)
	r.Abilities = nil
	for i := range maxAuthorizeAbilities {
		r.Abilities = append(r.Abilities, fmt.Sprintf("%0*d", maxAbilityLength, i))
	}
	require.NoError(t, r.validate())
	body, err := json.Marshal(r)
	require.NoError(t, err)
	assert.Less(t, len(body), maxAuthorizeBody)

	assert.Equal(t, didkey.MaxLength, maxCallerLength, "a machine's did:key may call")
	assert.Less(t, 2*len(agreement.RentalCatalog().Abilities()), maxAuthorizeAbilities, "well over every ability a catalog grants")
}

// The vehicle goes into a directory URL, so it may not say which URL.
func TestAuthorizeRequest_VehicleIsPlainDIDSyntax(t *testing.T) {
	for v, ok := range map[string]bool{
		"did:dimo:abc": true, "did:erc721:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:42": true, "did:web:example.com%3A8443:car": true,
		"did:dimo:a/../x": false, "did:dimo:a/control": false, "did:dimo:a?x=1": false, "did:dimo:a#f": false,
		"did:dimo:a%2Fcontrol": false, "did:dimo:a%5cb": false, "did:dimo:a b": false, "did:dimo:a%2": false, "did:dimo:a\n": false, "did:dimo:": false, "car": false,
	} {
		r := AuthorizeRequest{Caller: renter, Vehicle: v, Abilities: []string{"telemetry:read"}}
		assert.Equal(t, ok, r.validate() == nil, "%q", v)
	}
}

// didsInUse is every form of DID in use, in this repository's code and tests and
// in dimo-node: machines' did:keys, the longest last, and the others.
func didsInUse(t *testing.T) (machines, others []string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p256, err := didkey.Encode(&key.PublicKey)
	require.NoError(t, err)
	machines = []string{p256}
	for _, params := range []mldsa.Parameters{mldsa.MLDSA65(), mldsa.MLDSA87()} {
		priv, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		k, err := didkey.FromMLDSA(priv.PublicKey())
		require.NoError(t, err)
		machines = append(machines, k.DIDKey())
	}
	return machines, []string{
		"did:dimo:7gsi6lv2eui5myq246bdqw6i", "did:dimo:dauth", "did:dimo:order1-02",
		"did:erc721:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:42",
		"did:erc721:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF:115792089237316195423570985008687907853269984665640564039457584007913129639935",
		"did:nft:137:0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF_7",
		"did:ethr:0xcd445F4c6bDAD32b68a2939b912150Fe3C88803E", "did:ethr:137:0xcd445F4c6bDAD32b68a2939b912150Fe3C88803E",
		"did:web:relay.example", "did:web:fleet.example:cars:7", "did:web:example.com%3A3000:u", "did:web:example.com%3a3000",
		"did:plc:ewvi7nxzyoun6zhxrhs64oiz",
	}
}

// Each passes in each place a request may name it.
func TestAuthorizeRequest_TakesEveryDIDInUse(t *testing.T) {
	machines, vehicles := didsInUse(t)
	assert.Greater(t, len(machines[2]), maxDIDLength, "a post-quantum did:key is the longest DID there is")
	for _, d := range append(machines, vehicles...) {
		r := AuthorizeRequest{Caller: d, ClientID: d, Vehicle: "did:dimo:car", Abilities: []string{"telemetry:read"}}
		assert.NoError(t, r.validate(), "as caller and clientId: %.80s", d)
	}
	for _, d := range vehicles {
		r := AuthorizeRequest{Caller: renter, Vehicle: d, Abilities: []string{"telemetry:read"}}
		assert.NoError(t, r.validate(), "as vehicle: %s", d)
		r.URI = "at://" + d + "/" + delegation.CollectionDelegation + "/3n4m4pztf6un2"
		assert.NoError(t, r.validate(), "as the grant's repository: %s", d)
		reg := nodeReg("n1", d)
		reg.IssuerDIDs = []string{d}
		assert.NoError(t, ValidateRegistration(reg, "https://auth.test", nil), "as a node's DID: %s", d)
	}
}

// And the host finds the grant to each by itself, and answers with it, whichever
// store looks it up.
func TestAuthorizeAnyGrant_FindsEveryDIDInUse(t *testing.T) {
	machines, others := didsInUse(t)
	for name, st := range stores(t) {
		t.Run(name, func(t *testing.T) {
			h := newHost(t, st)
			org := newOrgDID()
			car := carOf(org)
			h.fleet(org)
			dids := append(others, machines[0])
			if name == "memory" {
				// Postgres can't store a grant to a post-quantum did:key, and never
				// could: its assignee is longer than a row of commits_assignee_idx.
				dids = append(dids, machines[1:]...)
			}
			for i, d := range dids {
				h.clock = day(5)
				uri := h.writeGrantAs(fmt.Sprint("to-", i), org, d, car)
				status, body := h.authorizeAny(d, car, "telemetry:write")
				if assert.Equal(t, http.StatusOK, status, "%.80s: %v", d, body) {
					assert.Equal(t, []any{uri}, body["chain"])
				}
			}
		})
	}
}

// What a customer node may send is refused for its size before anything is
// evaluated, asked of the directory, or logged. DIMO's own issuers are held to
// the same.
func TestAuthorize_OversizedRequestsCostNothing(t *testing.T) {
	var buf lockedBuffer
	h := newRegistryHost(t, []store.IssuerRegistration{nodeReg("n1", din1DID)}, logTo(&buf))
	n1 := h.serveNode("n1")
	ok := AuthorizeRequest{Caller: renter, Vehicle: "did:dimo:car", Abilities: []string{"telemetry:read"}}
	many, long, huge := ok, ok, ok
	many.Abilities = manyAbilities(maxAuthorizeAbilities + 1)
	long.Vehicle = longDID(maxDIDLength + 1)
	huge.Abilities = manyAbilities(100_000)
	for name, token := range map[string]func() string{
		"node":   func() string { return n1.identity(t, din1DID) },
		"static": func() string { return h.issuer.identity(t, dauthDID) },
	} {
		for _, c := range []struct {
			req    AuthorizeRequest
			status int
		}{{many, http.StatusBadRequest}, {long, http.StatusBadRequest}, {huge, http.StatusRequestEntityTooLarge}} {
			status, body, err := h.send(http.MethodPost, "/authorize", token(), c.req)
			require.NoError(t, err)
			assert.Equal(t, c.status, status, "%s: %v", name, body)
		}
	}
	assert.Zero(t, h.directory.calls)
	assert.Empty(t, buf.lines(t))

	// Other routes keep the app's own limit.
	status, raw := h.raw(http.MethodPut, "/admin/issuers/n2", h.nc(), strings.Repeat(" ", maxAuthorizeBody+1)+"{}")
	assert.Equal(t, http.StatusBadRequest, status, raw)
}

// Fiber inflates a compressed body without a limit wherever one is read, so no
// route takes one, however the header is written and whoever sends it.
func TestServer_RefusesCompressedBodies(t *testing.T) {
	h := newRegistryHost(t, nil)
	var zipped bytes.Buffer
	w := gzip.NewWriter(&zipped)
	_, err := w.Write([]byte(`{"kind":"org"}`))
	require.NoError(t, err)
	require.NoError(t, w.Close())
	send := func(method, path, as string, body []byte, encodings ...string) int {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for _, e := range encodings {
			req.Header.Add("Content-Encoding", e)
		}
		if as != "" {
			require.NoError(t, h.issuer.present(req, h.issuer.identity(t, as)))
		}
		resp, err := h.app.Test(req, -1)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Every route the app has, so one added later is covered too.
	tried := 0
	for _, r := range h.app.GetRoutes(true) {
		if r.Method == http.MethodHead || r.Path == "/ping" || r.Path == "/health" {
			continue
		}
		tried++
		path := strings.NewReplacer(":org", "did:dimo:org", ":collection", "c", ":rkey", "k", ":did", "did:dimo:x", ":id", "i", ":vehicle", "did:dimo:v", ":nodeId", "n1").Replace(r.Path)
		assert.Equal(t, http.StatusUnsupportedMediaType, send(r.Method, path, "", zipped.Bytes(), "gzip"), "%s %s", r.Method, r.Path)
	}
	assert.Greater(t, tried, 20)

	const party = "/parties/did:dimo:x"
	for _, encodings := range [][]string{{"gzip"}, {"br"}, {"deflate"}, {"GZIP"}, {"identity, gzip"}, {"identity", "gzip"}, {"gzip", "identity"}, {"gzip, gzip"}} {
		assert.Equal(t, http.StatusUnsupportedMediaType, send(http.MethodPut, party, dimoDID, zipped.Bytes(), encodings...), encodings)
	}
	for _, encodings := range [][]string{nil, {"identity"}} {
		assert.Equal(t, http.StatusOK, send(http.MethodPut, party, dimoDID, []byte(`{"kind":"org"}`), encodings...), encodings)
	}
}

func TestResolver_ControlCacheIsBounded(t *testing.T) {
	clock := newTestClock()
	dir := &fakeDirectory{}
	r := &Resolver{Store: store.NewMemoryStore(), Control: dir, Now: clock.now}
	ask := func(i int) {
		_, err := r.ControlState(t.Context(), fmt.Sprintf("did:dimo:v%d", i))
		require.NoError(t, err)
	}
	for i := range 2*maxCachedControls + 5 {
		ask(i)
		require.LessOrEqual(t, len(r.cache), maxCachedControls)
	}
	last := 2*maxCachedControls + 4
	calls := dir.calls
	ask(last)
	assert.Equal(t, calls, dir.calls, "the newest is still cached")

	// Expired states go first, so a live one is not dropped for them.
	clock.advance(DefaultControlCacheTTL)
	for i := range maxCachedControls {
		ask(10*maxCachedControls + i)
	}
	assert.LessOrEqual(t, len(r.cache), maxCachedControls)
	assert.NotContains(t, r.cache, fmt.Sprintf("did:dimo:v%d", last))
	calls = dir.calls
	for i := range maxCachedControls {
		ask(10*maxCachedControls + i)
	}
	assert.Equal(t, calls, dir.calls)
}

// An ability asked for twice is answered once, in the order asked.
func TestAuthorize_RepeatedAbilities(t *testing.T) {
	booking := agreement.CommitPolicy()
	h := newHostWith(t, store.NewMemoryStore(), Policies{booking.Name: booking})
	org := newOrgDID()
	h.fleet(org)
	status, body := h.authorize(day(2), "", org, carOf(org), "command:unlock", "command:lock", "command:unlock", "command:lock")
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, []any{"command:unlock", "command:lock"}, body["live"])
}
