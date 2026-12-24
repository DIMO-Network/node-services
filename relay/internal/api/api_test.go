package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/internal/pgtest"

	"github.com/DIMO-Network/node-services/relay/internal/checks"
	"github.com/DIMO-Network/node-services/relay/internal/links"
	"github.com/DIMO-Network/node-services/relay/internal/nodes"
	"github.com/DIMO-Network/node-services/relay/internal/worldtest"
)

var (
	did    = worldtest.DID
	wallet = worldtest.Wallet
)

const (
	baseURL  = "https://node-relay.example"
	dauthIss = "https://dauth.example/signin"
	dexIss   = "https://auth.example"
	origin   = "https://login.example"
	acme     = "https://nodes.acme.com"
)

type rig struct {
	*Server
	t       *testing.T
	w       *worldtest.World
	h       http.Handler
	set     *links.Set
	key     *rsa.PrivateKey
	log     *bytes.Buffer
	me      *person
	refresh func()
}

// person is somebody with a DID, a key and a wallet.
type person struct {
	did, wallet string
	key         *dpop.Key
}

func newPerson(t *testing.T, name string, n int) *person {
	t.Helper()
	k, err := dpop.GenerateKey()
	require.NoError(t, err)
	return &person{did(name), wallet(n), k}
}

// newRig is the API with node acme, node b, and a person whose vehicle 7 is
// did("car") and granted to the relay.
func newRig(t *testing.T) *rig {
	t.Helper()
	w := worldtest.New(t)
	store, err := links.Open(t.Context(), pgtest.URL(t), links.Limits{PerNode: 2, Total: 3})
	require.NoError(t, err)
	t.Cleanup(store.Close)
	require.NoError(t, store.StartFeed(t.Context(), 0))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	relayKey, err := dpop.GenerateKey()
	require.NoError(t, err)
	hc := &http.Client{Timeout: 5 * time.Second}
	list := &nodes.List{URL: w.NodeControl.URL, HTTP: hc, Now: time.Now}
	set := &links.Set{Store: store, Nodes: list}
	r := &rig{t: t, w: w, set: set, key: key, log: &bytes.Buffer{}, me: newPerson(t, "fleet", 1)}
	log := slog.New(slog.NewTextHandler(r.log, nil))
	keys := func(*jwt.Token) (any, error) { return &key.PublicKey, nil }
	r.Server = &Server{
		Auth:     &Auth{BaseURL: baseURL, Issuer: dauthIss, Keys: keys, SessionIssuer: dexIss, SessionKeys: keys, SessionClient: "node-relay", UseProof: store.UseProof},
		RelayDID: did("relay"), Nodes: list, Store: store, Reload: set.Reload, Origins: []string{origin}, WritesPerMinute: 1000, Log: log,
		Owner: func(ctx context.Context, token uint64) (string, error) {
			return (&checks.Identity{URL: w.Identity.URL, HTTP: hc}).OwnerNow(ctx, store, token)
		},
		Given:   (&checks.Grants{OrgHost: w.OrgHost.URL, HTTP: hc, Token: func(context.Context) (string, error) { return "tok", nil }, Key: relayKey}).Given,
		Address: (&links.Directory{URL: w.Directory.URL, HTTP: hc, Store: store, Log: log}).Address,
	}
	r.h = r.Handler()
	r.refresh = func() { require.NoError(t, list.Refresh(t.Context())) }
	w.SetNodes(worldtest.Node{ID: "acme", Hostname: "nodes.acme.com", ConnectCode: "code-a"}, worldtest.Node{ID: "b", Hostname: "b.example", ConnectCode: "code-b"})
	r.refresh()
	w.SetOwner(7, r.me.wallet)
	w.PublishAddress(did("car"), "")
	w.SetGrants(did("car"), worldtest.Grant(r.me.did, did("car")))
	return r
}

func (r *rig) sign(claims jwt.MapClaims) string {
	r.t.Helper()
	s, err := jwt.NewWithClaims(jwt.SigningMethodRS256, claims).SignedString(r.key)
	require.NoError(r.t, err)
	return s
}

func (p *person) identityClaims() jwt.MapClaims {
	return jwt.MapClaims{"iss": dauthIss, "aud": baseURL, "sub": p.did, "exp": time.Now().Add(time.Hour).Unix(), "scope": "read write",
		"cnf": map[string]string{"jkt": p.key.Thumbprint()}}
}

func (p *person) sessionClaims() jwt.MapClaims {
	return jwt.MapClaims{"iss": dexIss, "aud": "node-relay", "sub": "x", "iat": time.Now().Unix(), "exp": time.Now().Add(336 * time.Hour).Unix(), "ethereum_address": p.wallet, "nonce": p.did}
}

// request is one by p with both credentials.
func (r *rig) request(p *person, method, path, body string) *http.Request {
	r.t.Helper()
	req := httptest.NewRequest(method, baseURL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.identify(req, p, p.identityClaims())
	req.Header.Set(SessionHeader, r.sign(p.sessionClaims()))
	return req
}

func (r *rig) identify(req *http.Request, p *person, claims jwt.MapClaims) {
	r.t.Helper()
	tok := r.sign(claims)
	proof, err := p.key.Proof(req.Method, req.URL.String(), tok, time.Now())
	require.NoError(r.t, err)
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", proof)
}

func (r *rig) do(req *http.Request) (int, map[string]any) {
	r.t.Helper()
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, req)
	var out map[string]any
	if b := rec.Body.Bytes(); len(b) > 0 && b[0] == '{' {
		require.NoError(r.t, json.Unmarshal(b, &out))
	}
	return rec.Code, out
}

func body(node, code, vehicle string) string {
	b, _ := json.Marshal(putVehicle{node, code, vehicle})
	return string(b)
}

func (r *rig) put(p *person, token, b string) (int, map[string]any) {
	r.t.Helper()
	return r.do(r.request(p, http.MethodPut, "/v1/vehicles/"+token, b))
}

var good = body("acme", "code-a", did("car"))

func (r *rig) refused(status int, code string, gotStatus int, got map[string]any) {
	r.t.Helper()
	assert.Equal(r.t, status, gotStatus, got)
	assert.Equal(r.t, code, got["error"], got)
}

// connected is the rows there are, "token/did/node/controller/owner".
func (r *rig) connected() []string {
	r.t.Helper()
	all, err := r.Store.All(r.t.Context())
	require.NoError(r.t, err)
	out := []string{}
	for _, l := range all {
		out = append(out, strings.Join([]string{l.VehicleDID, l.NodeID, l.Controller, l.Owner, string(l.State)}, " "))
	}
	return out
}

func TestGetNode(t *testing.T) {
	r := newRig(t)
	get := func(id string, code ...string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodGet, baseURL+"/v1/nodes/"+id, nil)
		for _, c := range code {
			req.Header.Add(CodeHeader, c)
		}
		return r.do(req)
	}
	status, got := get("acme", "code-a")
	assert.Equal(t, 200, status)
	assert.Equal(t, map[string]any{"nodeId": "acme", "hostname": "nodes.acme.com", "relayDid": did("relay"), "address": acme}, got)
	_, wrong := get("acme", "code-b")
	for _, c := range [][]string{{"nope", "code-a"}, {"acme"}, {"acme", ""}, {"nope"}, {"acme", "CODE-A"}, {"b", "code-a"}} {
		status, got := get(c[0], c[1:]...)
		assert.Equal(t, 404, status, c)
		assert.Equal(t, wrong, got, "a wrong code and no such node answer alike")
	}
	// An address is logged by whatever is on the way, so a code there is refused,
	// a right one too, and the answer says what to do.
	for _, id := range []string{"acme?code=code-a", "acme?code=nope", "acme?code", "nope?code=code-a"} {
		status, got := get(id, "code-a")
		r.refused(400, "code-in-address", status, got)
		assert.Contains(t, got["message"], CodeHeader)
	}
	assert.NotContains(t, r.log.String(), "code-a")
}

func TestPutVehicle(t *testing.T) {
	r := newRig(t)
	status, got := r.put(r.me, "7", good)
	require.Equal(t, 200, status, got)
	assert.Equal(t, "waiting-address", got["state"])
	assert.Equal(t, acme, got["address"])
	assert.Equal(t, "nodes.acme.com", got["hostname"])
	assert.EqualValues(t, 7, got["tokenId"])
	_, ok := r.set.ByToken("acme", 7)
	assert.False(t, ok)

	r.w.PublishAddress(did("car"), acme)
	status, got = r.put(r.me, "7", good)
	require.Equal(t, 200, status)
	assert.Equal(t, "sending", got["state"])
	route, ok := r.set.ByToken("acme", 7)
	assert.True(t, ok, "this pod goes by it at once")
	assert.Equal(t, did("car"), route.VehicleDID)

	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, r.request(r.me, http.MethodGet, "/v1/vehicles", ""))
	var list []map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &list))
	require.Len(t, list, 1)
	assert.Equal(t, "sending", list[0]["state"])
	assert.Equal(t, did("relay"), list[0]["relayDid"])
	assert.Equal(t, did("car"), list[0]["vehicleDid"])
	assert.NotContains(t, rec.Body.String(), "code-a")

	for _, p := range []string{r.me.did, r.me.wallet, did("car"), "code-a"} {
		assert.NotContains(t, r.log.String(), p)
	}
}

func TestPutVehicle_Refusals(t *testing.T) {
	r := newRig(t)
	for name, tt := range map[string]struct {
		token, body string
		status      int
		code        string
	}{
		"a wrong code":           {"7", body("acme", "nope", did("car")), 404, "unknown-node"},
		"no code":                {"7", body("acme", "", did("car")), 404, "unknown-node"},
		"another node's code":    {"7", body("b", "code-a", did("car")), 404, "unknown-node"},
		"an unknown node":        {"7", body("nope", "code-a", did("car")), 404, "unknown-node"},
		"another's vehicle":      {"8", good, 403, "not-owner"},
		"no DID":                 {"7", body("acme", "code-a", ""), 400, "bad-request"},
		"a DID that is a path":   {"7", body("acme", "code-a", "did:dimo:../../export?x=aaaaaaa"), 400, "bad-request"},
		"a DID with a query":     {"7", body("acme", "code-a", did("car")+"?x"), 400, "bad-request"},
		"another method's DID":   {"7", body("acme", "code-a", "did:web:example.com"), 400, "bad-request"},
		"no JSON":                {"7", "hello", 400, "bad-request"},
		"a big body":             {"7", `{"code":"` + strings.Repeat("a", maxBody) + `"}`, 413, "bad-request"},
		"token 0":                {"0", good, 400, "bad-request"},
		"a token with a sign":    {"+7", good, 400, "bad-request"},
		"a token with zeroes":    {"07", good, 400, "bad-request"},
		"a token past the store": {"9223372036854775808", good, 400, "bad-request"},
		"a token that isn't one": {"x", good, 400, "bad-request"},
	} {
		t.Run(name, func(t *testing.T) {
			r.t = t
			status, got := r.put(r.me, tt.token, tt.body)
			r.refused(tt.status, tt.code, status, got)
		})
	}
	r.t = t
	assert.Empty(t, r.connected())

	r.w.SetOwner(7, "") // burned
	status, got := r.put(r.me, "7", good)
	r.refused(403, "not-owner", status, got)
	r.w.SetOwner(7, r.me.wallet)
	r.w.SetGrants(did("car"))
	status, got = r.put(r.me, "7", good)
	r.refused(409, "no-grant", status, got)
	assert.Contains(t, got["message"], did("relay"))
	r.w.SetGrants(did("car"), worldtest.Grant(r.me.did, did("car")))
	for _, down := range []string{"identity", "orghost", "directory"} {
		r.w.Down(down, true)
		status, got = r.put(r.me, "7", good)
		r.refused(503, "unavailable", status, got)
		r.w.Down(down, false)
	}
	assert.Empty(t, r.connected())
}

func TestPutVehicle_Full(t *testing.T) {
	r := newRig(t)
	for i, token := range []string{"7", "8", "9"} {
		car := did("car" + string(rune('a'+i)))
		r.w.SetOwner(uint64(7+i), r.me.wallet)
		r.w.PublishAddress(car, "")
		r.w.SetGrants(car, worldtest.Grant(r.me.did, car))
		status, got := r.put(r.me, token, body("acme", "code-a", car))
		if i < 2 {
			require.Equal(t, 200, status, got)
			continue
		}
		r.refused(409, "node-full", status, got)
	}
	r.w.SetOwner(9, r.me.wallet)
	status, got := r.put(r.me, "9", body("b", "code-b", did("cara")))
	r.refused(409, "did-taken", status, got)
}

// Every app a driver logs in to holds a DIMO session with that driver's address.
// None but the relay's own client's may route the driver's vehicle.
func TestPutVehicle_RefusesAnotherAppsSession(t *testing.T) {
	r := newRig(t)
	for name, change := range map[string]func(c jwt.MapClaims){
		"another app's":           func(c jwt.MapClaims) { c["aud"] = "some-app" },
		"another's and ours":      func(c jwt.MapClaims) { c["aud"] = []string{"some-app", "node-relay"} },
		"ours and another's":      func(c jwt.MapClaims) { c["aud"] = []string{"node-relay", "some-app"} },
		"ours twice":              func(c jwt.MapClaims) { c["aud"] = []string{"node-relay", "node-relay"} },
		"no audience":             func(c jwt.MapClaims) { delete(c, "aud") },
		"another issuer":          func(c jwt.MapClaims) { c["iss"] = dauthIss },
		"expired":                 func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() },
		"never expires":           func(c jwt.MapClaims) { delete(c, "exp") },
		"no wallet":               func(c jwt.MapClaims) { delete(c, "ethereum_address") },
		"the zero address":        func(c jwt.MapClaims) { c["ethereum_address"] = wallet(0) },
		"a wallet that isn't one": func(c jwt.MapClaims) { c["ethereum_address"] = "0x1" },
	} {
		claims := r.me.sessionClaims()
		change(claims)
		for _, method := range []string{http.MethodPut, http.MethodDelete} {
			req := r.request(r.me, method, "/v1/vehicles/7", good)
			req.Header.Set(SessionHeader, r.sign(claims))
			status, got := r.do(req)
			assert.Equal(t, 401, status, "%s %s: %v", method, name, got)
		}
	}
	assert.Empty(t, r.connected())
	// The same claims with aud in a list of one are ours.
	claims := r.me.sessionClaims()
	claims["aud"] = []string{"node-relay"}
	req := r.request(r.me, http.MethodPut, "/v1/vehicles/7", good)
	req.Header.Set(SessionHeader, r.sign(claims))
	status, got := r.do(req)
	assert.Equal(t, 200, status, got)
}

// A session lasts two weeks, but connects only for its first hour. Reading and
// disconnecting take it as long as it lasts, and for whomever it was asked.
func TestPutVehicle_OldSession(t *testing.T) {
	r := newRig(t)
	for name, tt := range map[string]struct {
		iat    any
		status int
	}{
		"59 minutes": {time.Now().Add(-59 * time.Minute).Unix(), 200},
		"61 minutes": {time.Now().Add(-61 * time.Minute).Unix(), 401},
		"no time":    {nil, 401},
		"tomorrow":   {time.Now().Add(24 * time.Hour).Unix(), 401},
	} {
		claims := r.me.sessionClaims()
		claims["iat"] = tt.iat
		if tt.iat == nil {
			delete(claims, "iat")
		}
		req := r.request(r.me, http.MethodPut, "/v1/vehicles/7", good)
		req.Header.Set(SessionHeader, r.sign(claims))
		status, got := r.do(req)
		assert.Equal(t, tt.status, status, "%s: %v", name, got)
	}
	claims := r.me.sessionClaims()
	claims["iat"] = time.Now().Add(-300 * time.Hour).Unix()
	delete(claims, "nonce")
	for _, tt := range []struct {
		method, path string
		status       int
	}{{http.MethodGet, "/v1/vehicles", 200}, {http.MethodDelete, "/v1/vehicles/7", 204}} {
		req := httptest.NewRequest(tt.method, baseURL+tt.path, nil)
		req.Header.Set(SessionHeader, r.sign(claims))
		rec := httptest.NewRecorder()
		r.h.ServeHTTP(rec, req)
		assert.Equal(t, tt.status, rec.Code, tt.method)
	}
}

func TestPutVehicle_IdentityToken(t *testing.T) {
	r := newRig(t)
	other := newPerson(t, "other", 1)
	bad := map[string]func(req *http.Request){
		"none":       func(req *http.Request) { req.Header.Del("Authorization") },
		"no session": func(req *http.Request) { req.Header.Del(SessionHeader) },
		"for another service": func(req *http.Request) {
			c := r.me.identityClaims()
			c["aud"] = "https://org.example"
			r.identify(req, r.me, c)
		},
		"another issuer":      func(req *http.Request) { c := r.me.identityClaims(); c["iss"] = dexIss; r.identify(req, r.me, c) },
		"read only":           func(req *http.Request) { c := r.me.identityClaims(); c["scope"] = "read"; r.identify(req, r.me, c) },
		"no scope":            func(req *http.Request) { c := r.me.identityClaims(); delete(c, "scope"); r.identify(req, r.me, c) },
		"expired":             func(req *http.Request) { c := r.me.identityClaims(); c["exp"] = 1; r.identify(req, r.me, c) },
		"bound to no key":     func(req *http.Request) { c := r.me.identityClaims(); delete(c, "cnf"); r.identify(req, r.me, c) },
		"copied: another key": func(req *http.Request) { r.identify(req, other, r.me.identityClaims()) },
		"no proof":            func(req *http.Request) { req.Header.Del("DPoP") },
		"two proofs":          func(req *http.Request) { req.Header.Add("DPoP", req.Header.Get("DPoP")) },
		"as a bearer": func(req *http.Request) {
			req.Header.Set("Authorization", strings.Replace(req.Header.Get("Authorization"), "DPoP", "Bearer", 1))
		},
		"a proof of another path": func(req *http.Request) {
			tok := strings.TrimPrefix(req.Header.Get("Authorization"), "DPoP ")
			p, _ := r.me.key.Proof(req.Method, baseURL+"/v1/vehicles/8", tok, time.Now())
			req.Header.Set("DPoP", p)
		},
		"a proof of another method": func(req *http.Request) {
			tok := strings.TrimPrefix(req.Header.Get("Authorization"), "DPoP ")
			p, _ := r.me.key.Proof(http.MethodDelete, req.URL.String(), tok, time.Now())
			req.Header.Set("DPoP", p)
		},
		"an old proof": func(req *http.Request) {
			tok := strings.TrimPrefix(req.Header.Get("Authorization"), "DPoP ")
			p, _ := r.me.key.Proof(req.Method, req.URL.String(), tok, time.Now().Add(-proofAge-time.Minute))
			req.Header.Set("DPoP", p)
		},
		"unsigned": func(req *http.Request) {
			s, _ := jwt.NewWithClaims(jwt.SigningMethodNone, r.me.identityClaims()).SignedString(jwt.UnsafeAllowNoneSignatureType)
			p, _ := r.me.key.Proof(req.Method, req.URL.String(), s, time.Now())
			req.Header.Set("Authorization", "DPoP "+s)
			req.Header.Set("DPoP", p)
		},
	}
	for name, change := range bad {
		req := r.request(r.me, http.MethodPut, "/v1/vehicles/7", good)
		change(req)
		status, got := r.do(req)
		assert.Equal(t, 401, status, "%s: %v", name, got)
	}
	assert.Empty(t, r.connected())
}

// A stranger with good credentials of their own, and everything public about the
// victim: the token id, the DID and the connect link.
func TestStranger(t *testing.T) {
	r := newRig(t)
	r.w.PublishAddress(did("car"), "https://b.example")
	evil := newPerson(t, "evil", 66)
	evilCar := did("evilcar")
	r.w.SetOwner(66, evil.wallet)
	r.w.PublishAddress(evilCar, "")
	r.w.SetGrants(evilCar, worldtest.Grant(evil.did, evilCar))
	// Anybody can write a grant that names the victim's vehicle; it gives nothing.
	claimed := worldtest.Grant(evil.did, did("car"))
	claimed["refused"] = "not_controller"
	delete(claimed, "coverage")
	r.w.SetGrants(did("car"), claimed, worldtest.Grant(r.me.did, did("car")))

	try := func(token, vehicle string) (int, map[string]any) {
		return r.put(evil, token, body("b", "code-b", vehicle))
	}
	status, got := try("7", evilCar)
	r.refused(403, "not-owner", status, got)
	status, got = try("7", did("car"))
	r.refused(403, "not-owner", status, got)
	status, got = try("66", did("car"))
	r.refused(409, "no-grant", status, got)
	assert.Empty(t, r.connected())

	// Against a vehicle that is connected.
	status, got = r.put(r.me, "7", good)
	require.Equal(t, 200, status, got)
	before := r.connected()
	try("7", evilCar)
	try("7", did("car"))
	try("66", did("car"))
	status, got = r.do(r.request(evil, http.MethodDelete, "/v1/vehicles/7", ""))
	r.refused(404, "not-connected", status, got)
	assert.Equal(t, before, r.connected())
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, r.request(evil, http.MethodGet, "/v1/vehicles", ""))
	assert.JSONEq(t, `[]`, rec.Body.String())

	// The victim's session leaked. It names the victim's DID, or none, and the
	// stranger brings all the rest: a DID, a vehicle with a grant, and a node. It
	// connects nothing, neither the vehicle that sends nor one that doesn't yet.
	r.w.SetOwner(8, r.me.wallet)
	for name, change := range map[string]func(c jwt.MapClaims){
		"as it is":      func(jwt.MapClaims) {},
		"without a DID": func(c jwt.MapClaims) { delete(c, "nonce") },
		"another nonce": func(c jwt.MapClaims) { c["nonce"] = "x" },
	} {
		for _, token := range []string{"7", "8"} {
			claims := r.me.sessionClaims()
			change(claims)
			req := r.request(evil, http.MethodPut, "/v1/vehicles/"+token, body("b", "code-b", evilCar))
			req.Header.Set(SessionHeader, r.sign(claims))
			status, got = r.do(req)
			r.refused(401, "sign-in-again", status, got)
			assert.Equal(t, before, r.connected(), name)
		}
	}

	// One credential of each: the victim's session with the stranger's DID, as if
	// a session leaked, still doesn't get the victim's DID; and the stranger's
	// session with the victim's identity doesn't get the vehicle.
	mixed := &person{did: evil.did, wallet: r.me.wallet, key: evil.key}
	status, got = r.put(mixed, "7", body("b", "code-b", did("car")))
	r.refused(409, "no-grant", status, got)
	mixed = &person{did: r.me.did, wallet: evil.wallet, key: r.me.key}
	status, got = r.put(mixed, "7", body("b", "code-b", did("car")))
	r.refused(403, "not-owner", status, got)
	assert.Equal(t, before, r.connected())
}

// Somebody the controller lets read the vehicle, and nothing else, knows the
// vehicle and may even hold a good connect link.
func TestReader(t *testing.T) {
	r := newRig(t)
	reader := newPerson(t, "reader", 3)
	r.w.PublishAddress(did("car"), acme)
	status, got := r.put(r.me, "7", good)
	require.Equal(t, 200, status, got)
	before := r.connected()
	status, got = r.put(reader, "7", body("b", "code-b", did("car")))
	r.refused(403, "not-owner", status, got)
	// The same with the owner's session at hand, as an app of the owner's has it.
	status, got = r.put(&person{did: reader.did, wallet: r.me.wallet, key: reader.key}, "7", body("b", "code-b", did("car")))
	r.refused(409, "no-grant", status, got)
	status, got = r.do(r.request(reader, http.MethodDelete, "/v1/vehicles/7", ""))
	r.refused(404, "not-connected", status, got)
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, r.request(reader, http.MethodGet, "/v1/vehicles", ""))
	assert.JSONEq(t, `[]`, rec.Body.String())

	// The controller's own token, if it may only read, changes nothing either.
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		req := r.request(r.me, method, "/v1/vehicles/7", body("b", "code-b", did("car")))
		c := r.me.identityClaims()
		c["scope"] = "read"
		r.identify(req, r.me, c)
		status, _ = r.do(req)
		assert.Equal(t, 401, status)
	}
	assert.Equal(t, before, r.connected())
}

// The seller, after the NFT and the DID went to a buyer.
func TestFormerOwner(t *testing.T) {
	r := newRig(t)
	seller, buyer := r.me, newPerson(t, "buyer", 2)
	r.w.PublishAddress(did("car"), acme)
	status, _ := r.put(seller, "7", good)
	require.Equal(t, 200, status)

	// Only the NFT is sold: the seller can't connect again, and the buyer can't
	// yet either, without the DID.
	r.w.SetOwner(7, buyer.wallet)
	status, got := r.put(seller, "7", good)
	r.refused(403, "not-owner", status, got)
	status, got = r.put(buyer, "7", body("b", "code-b", did("car")))
	r.refused(409, "no-grant", status, got)

	// The DID follows. The seller's grant is over, and the buyer makes one.
	r.w.Transfer(did("car"))
	over := worldtest.Grant(seller.did, did("car"))
	over["refused"] = "not_controller"
	delete(over, "coverage")
	r.w.SetGrants(did("car"), over)
	r.w.SetOwner(7, seller.wallet) // even if identity-api still says so
	status, got = r.put(seller, "7", good)
	r.refused(409, "no-grant", status, got)
	r.w.SetOwner(7, buyer.wallet)
	r.w.SetGrants(did("car"), over, worldtest.Grant(buyer.did, did("car")))
	status, got = r.put(buyer, "7", body("b", "code-b", did("car")))
	require.Equal(t, 200, status, got)

	// The row is the buyer's now: the seller neither sees nor removes it.
	status, got = r.do(r.request(seller, http.MethodDelete, "/v1/vehicles/7", ""))
	r.refused(404, "not-connected", status, got)
	rec := httptest.NewRecorder()
	r.h.ServeHTTP(rec, r.request(seller, http.MethodGet, "/v1/vehicles", ""))
	assert.JSONEq(t, `[]`, rec.Body.String())
	_, ok := r.set.ByToken("acme", 7)
	assert.False(t, ok, "the seller's node")
}

func TestReplayedAndAltered(t *testing.T) {
	r := newRig(t)
	again := func(req *http.Request, method, path, b string) *http.Request {
		out := httptest.NewRequest(method, baseURL+path, strings.NewReader(b))
		out.Header = maps.Clone(req.Header)
		return out
	}
	put := r.request(r.me, http.MethodPut, "/v1/vehicles/7", good)
	status, got := r.do(put)
	require.Equal(t, 200, status, got)
	del := r.request(r.me, http.MethodDelete, "/v1/vehicles/7", "")
	status, _ = r.do(del)
	require.Equal(t, 204, status)

	// The owner disconnected; whoever copied the first request can't undo that,
	// as it was or pointed at another node.
	status, _ = r.do(again(put, http.MethodPut, "/v1/vehicles/7", good))
	assert.Equal(t, 401, status)
	status, _ = r.do(again(put, http.MethodPut, "/v1/vehicles/7", body("b", "code-b", did("car"))))
	assert.Equal(t, 401, status)
	assert.Empty(t, r.connected())

	// A copied request that never arrived goes to no other vehicle or method.
	fresh := r.request(r.me, http.MethodPut, "/v1/vehicles/7", good)
	status, _ = r.do(again(fresh, http.MethodPut, "/v1/vehicles/8", good))
	assert.Equal(t, 401, status)
	status, _ = r.do(again(fresh, http.MethodDelete, "/v1/vehicles/7", ""))
	assert.Equal(t, 401, status)

	// A connect link the owner of the node replaced is dead, for a vehicle that
	// isn't connected and one that is.
	status, _ = r.put(r.me, "7", good)
	require.Equal(t, 200, status)
	r.w.SetNodes(worldtest.Node{ID: "acme", Hostname: "nodes.acme.com", ConnectCode: "code-new"})
	r.refresh()
	status, got = r.put(r.me, "7", good)
	r.refused(404, "unknown-node", status, got)
	assert.Len(t, r.connected(), 1, "and changes nothing for who is connected")
}

func TestDeleteVehicle_EitherCredential(t *testing.T) {
	r := newRig(t)
	r.w.PublishAddress(did("car"), acme)
	for _, header := range []string{"Authorization", SessionHeader} {
		status, got := r.put(r.me, "7", good)
		require.Equal(t, 200, status, got)
		req := r.request(r.me, http.MethodDelete, "/v1/vehicles/7", "")
		req.Header.Del(header)
		status, _ = r.do(req)
		assert.Equal(t, 204, status)
		_, ok := r.set.ByToken("acme", 7)
		assert.False(t, ok, "stops here at once")
		assert.Empty(t, r.connected())
	}
	req := r.request(r.me, http.MethodDelete, "/v1/vehicles/7", "")
	req.Header.Del("Authorization")
	req.Header.Del(SessionHeader)
	status, _ := r.do(req)
	assert.Equal(t, 401, status)
	// A bad credential is not made good by the other one.
	req = r.request(r.me, http.MethodDelete, "/v1/vehicles/7", "")
	req.Header.Set(SessionHeader, "x")
	status, _ = r.do(req)
	assert.Equal(t, 401, status)
}

func TestMove_StopsOldNodeFirst(t *testing.T) {
	r := newRig(t)
	r.w.PublishAddress(did("car"), acme)
	status, _ := r.put(r.me, "7", good)
	require.Equal(t, 200, status)
	sends := func() (a, b bool) {
		_, a = r.set.ByToken("acme", 7)
		_, b = r.set.ByToken("b", 7)
		return a, b
	}
	status, got := r.put(r.me, "7", body("b", "code-b", did("car")))
	require.Equal(t, 200, status)
	assert.Equal(t, "elsewhere", got["state"])
	assert.Equal(t, "https://b.example", got["address"])
	a, b := sends()
	assert.False(t, a)
	assert.False(t, b)
	r.w.PublishAddress(did("car"), "https://b.example")
	status, _ = r.put(r.me, "7", body("b", "code-b", did("car")))
	require.Equal(t, 200, status)
	a, b = sends()
	assert.False(t, a)
	assert.True(t, b)
}

// The address is taken away while the request runs, before the row exists: the
// feed has no row to write that to.
func TestPutVehicle_AddressChangesMeanwhile(t *testing.T) {
	r := newRig(t)
	r.w.PublishAddress(did("car"), acme)
	reads := 0
	r.w.OnRead(func(string) {
		if reads++; reads == 2 {
			r.w.PublishAddress(did("car"), "")
		}
	})
	status, got := r.put(r.me, "7", good)
	require.Equal(t, 200, status, got)
	assert.Equal(t, "waiting-address", got["state"])
	_, ok := r.set.ByToken("acme", 7)
	assert.False(t, ok)

	// And when the second read fails, nothing is sent on a guess.
	r.w.PublishAddress(did("car"), acme)
	r.w.OnRead(nil)
	first := true
	address := r.Address
	r.Address = func(ctx context.Context, v string) (string, error) {
		if first {
			first = false
			return address(ctx, v)
		}
		return "", errors.New("down")
	}
	status, got = r.put(r.me, "7", good)
	r.refused(503, "unavailable", status, got)
	require.NoError(t, r.set.Reload(t.Context()))
	_, ok = r.set.ByToken("acme", 7)
	assert.False(t, ok)

	// A vehicle that was sending goes on, also from before: its row was there, so
	// the feed tells, and a second read would add nothing.
	r.Address = address
	status, got = r.put(r.me, "7", good)
	require.Equal(t, 200, status, got)
	route, ok := r.set.ByToken("acme", 7)
	require.True(t, ok)
	first = true
	r.Address = func(ctx context.Context, v string) (string, error) {
		if first {
			first = false
			return address(ctx, v)
		}
		return "", errors.New("down")
	}
	status, got = r.put(r.me, "7", good)
	require.Equal(t, 200, status, got)
	again, ok := r.set.ByToken("acme", 7)
	require.True(t, ok)
	assert.Equal(t, route.Since, again.Since)
}

func TestRefusesCompressedBodies(t *testing.T) {
	r := newRig(t)
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = io.WriteString(z, good)
	_ = z.Close()
	for _, enc := range [][]string{{"gzip"}, {"deflate"}, {"br"}, {"zstd"}, {"identity, gzip"}, {"identity", "gzip"}, {"gzip", "identity"}} {
		req := r.request(r.me, http.MethodPut, "/v1/vehicles/7", b.String())
		req.Header["Content-Encoding"] = enc
		status, got := r.do(req)
		r.refused(415, "encoded-body", status, got)
	}
	// As at every other service here, these say that the body is not compressed.
	for _, enc := range []string{"", "identity", " Identity "} {
		req := r.request(r.me, http.MethodPut, "/v1/vehicles/7", good)
		req.Header["Content-Encoding"] = []string{enc}
		status, got := r.do(req)
		assert.Equal(t, 200, status, "%q: %v", enc, got)
	}
}

func TestWriteLimit(t *testing.T) {
	r := newRig(t)
	r.WritesPerMinute = 2
	for range 2 {
		status, _ := r.do(r.request(r.me, http.MethodDelete, "/v1/vehicles/7", ""))
		assert.Equal(t, 404, status)
	}
	status, got := r.do(r.request(r.me, http.MethodDelete, "/v1/vehicles/7", ""))
	r.refused(429, "too-many-requests", status, got)
	other := newPerson(t, "other", 5)
	status, _ = r.do(r.request(other, http.MethodDelete, "/v1/vehicles/7", ""))
	assert.Equal(t, 404, status, "another caller isn't held up")
}

func TestCORS(t *testing.T) {
	r := newRig(t)
	for o, want := range map[string]string{origin: origin, "https://evil.example": "", "null": ""} {
		req := httptest.NewRequest(http.MethodOptions, baseURL+"/v1/vehicles/7", nil)
		req.Header.Set("Origin", o)
		rec := httptest.NewRecorder()
		r.h.ServeHTTP(rec, req)
		assert.Equal(t, want, rec.Header().Get("Access-Control-Allow-Origin"))
		assert.Equal(t, want != "", strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), CodeHeader))
		assert.Empty(t, rec.Header().Get("Access-Control-Allow-Credentials"))
	}
}

// What a vehicle's document names is compared, never dialed.
func TestNoDialToPublishedAddress(t *testing.T) {
	r := newRig(t)
	dialed := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { dialed = true }))
	defer srv.Close()
	for _, a := range []string{srv.URL, "https://localhost", "https://169.254.169.254"} {
		r.w.PublishAddress(did("car"), a)
		status, got := r.put(r.me, "7", good)
		require.Equal(t, 200, status)
		assert.Equal(t, "waiting-address", got["state"])
	}
	assert.False(t, dialed)
}

// A pod that started just now has no node list yet. It doesn't tell anybody that
// their node is gone.
func TestList_BeforeTheFirstNodeList(t *testing.T) {
	r := newRig(t)
	r.Nodes = &nodes.List{URL: "http://127.0.0.1:1", HTTP: http.DefaultClient, Now: time.Now}
	rec := httptest.NewRecorder()
	r.Handler().ServeHTTP(rec, r.request(r.me, http.MethodGet, "/v1/vehicles", ""))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body)
}

// aList is a node list that an earlier pod kept.
type aList string

func (l aList) KeepNodes(context.Context, []byte, time.Duration) error { return nil }
func (l aList) KeptNodes(context.Context) ([]byte, time.Duration, error) {
	return []byte(l), time.Hour, nil
}

// A pod that goes by the kept list sends by it, and has no connect codes. So it
// answers that it can't tell now, and not that a node or a link is no longer valid;
// nothing is connected and no node looks gone. Disconnecting needs no node.
func TestWithoutNodeControl(t *testing.T) {
	r := newRig(t)
	status, got := r.put(r.me, "7", good)
	require.Equal(t, 200, status, got)
	was := r.connected()

	r.Nodes = &nodes.List{URL: "http://127.0.0.1:1", HTTP: http.DefaultClient, Now: time.Now, Kept: aList(`[{"id":"acme","hostname":"nodes.acme.com"},{"id":"b","hostname":"b.example"}]`)}
	require.Error(t, r.Nodes.Refresh(t.Context()))
	require.True(t, r.Nodes.Loaded())
	r.h = r.Handler()
	for name, req := range map[string]*http.Request{
		"list":    r.request(r.me, http.MethodGet, "/v1/vehicles", ""),
		"connect": r.request(r.me, http.MethodPut, "/v1/vehicles/7", good),
		"move":    r.request(r.me, http.MethodPut, "/v1/vehicles/7", body("b", "code-b", did("car"))),
		"no code": r.request(r.me, http.MethodPut, "/v1/vehicles/7", body("b", "", did("car"))),
		"node":    r.request(r.me, http.MethodGet, "/v1/nodes/acme", ""),
	} {
		req.Header.Set(CodeHeader, "code-a")
		status, got := r.do(req)
		assert.Equal(t, 503, status, "%s: %v", name, got)
		assert.Equal(t, "unavailable", got["error"], name)
	}
	assert.Equal(t, was, r.connected())
	status, got = r.do(r.request(r.me, http.MethodDelete, "/v1/vehicles/7", ""))
	assert.Equal(t, 204, status, got)
}
