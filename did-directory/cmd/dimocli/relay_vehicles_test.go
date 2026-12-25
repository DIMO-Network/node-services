package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
)

const (
	testRelayDID = "did:dimo:relayrelayrelayrelayrela"
	testLink     = "https://login.dimo.org/connect-node#code=s3cret&node=acme"
)

// relayWorld is the controller's org host and DIMO's relay, as far as dimocli
// uses them, beside the real directory rules.
type relayWorld struct {
	t       *testing.T
	f       *fleet
	out     *bytes.Buffer
	dir     store.Store
	orgURL  string
	apiURL  string
	proofs  *dpop.Verifier
	mu      sync.Mutex
	records map[string]json.RawMessage // collection/key
	revoked map[string]bool
	writes  []string            // what was written where, in order
	links   map[string]string   // token: DID
	refuse  map[string]*refusal // "PUT /v1/vehicles/3": the relay's answer
	fail    map[string]bool     // "org DELETE", "relay DELETE"
	session string              // the one the relay takes
}

func (w *relayWorld) note(format string, args ...any) {
	w.writes = append(w.writes, fmt.Sprintf(format, args...))
}

func newRelayWorld(t *testing.T) *relayWorld {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	noWait(t)
	w := &relayWorld{t: t, out: &bytes.Buffer{}, proofs: dpop.NewVerifier(), records: map[string]json.RawMessage{}, revoked: map[string]bool{}, links: map[string]string{}, refuse: map[string]*refusal{}, fail: map[string]bool{}}
	dir, st := realDirectory(t)
	w.dir = st

	root, err := newFileSignerNew()
	require.NoError(t, err)
	op, err := signOpWith(t.Context(), root, &did.UnsignedOperation{Type: did.OpTypeCreate, RotationKeys: []string{root.DIDKey()},
		VerificationMethods: map[string]string{"signing": root.DIDKey()}, Services: map[string]did.Service{}})
	require.NoError(t, err)
	controller, err := did.DeriveFromGenesis(op)
	require.NoError(t, err)
	require.NoError(t, saveSigner(controller, root))
	_, err = dir.Submit(t.Context(), controller, op)
	require.NoError(t, err)
	pub, err := didkey.Decode(root.DIDKey())
	require.NoError(t, err)

	serve := func(base *string, h http.HandlerFunc) string {
		srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			w.mu.Lock()
			defer w.mu.Unlock()
			if r.Header.Get("Authorization") != "" {
				tok := strings.TrimPrefix(r.Header.Get("Authorization"), "DPoP ")
				_, err := w.proofs.Verify(r.Header.Get("DPoP"), r.Method, *base+r.URL.Path, tok)
				claims, _ := jwtClaims(tok)
				assert.NoError(t, err)
				assert.Contains(t, string(claims), *base, "the token is for this service")
			}
			h(rw, r)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	answer := func(rw http.ResponseWriter, status int, v any) {
		rw.WriteHeader(status)
		_ = json.NewEncoder(rw).Encode(v)
	}
	w.orgURL = serve(&w.orgURL, func(rw http.ResponseWriter, r *http.Request) {
		key, ok := strings.CutPrefix(r.URL.Path, "/orgs/"+controller+"/")
		require.True(t, ok, r.URL.Path)
		if w.fail["org "+r.Method] {
			answer(rw, http.StatusForbidden, map[string]string{"error": "no", "code": "forbidden"})
			return
		}
		rec, ok := w.records[key]
		switch {
		case r.Method == http.MethodGet && !strings.Contains(key, "/"):
			out := []map[string]any{}
			for k, rec := range w.records {
				if name, ok := strings.CutPrefix(k, key+"/"); ok && name > r.URL.Query().Get("after") {
					e := map[string]any{"rkey": name, "record": rec}
					if w.revoked[k] {
						e["tombstone"] = map[string]string{"by": "x"}
					}
					out = append(out, e)
				}
			}
			slices.SortFunc(out, func(a, b map[string]any) int { return strings.Compare(a["rkey"].(string), b["rkey"].(string)) })
			answer(rw, http.StatusOK, map[string]any{"records": out[:min(1, len(out))]})
		case r.Method == http.MethodGet && w.revoked[key]: // as the real one answers for a tombstone
			answer(rw, http.StatusGone, map[string]any{"uri": key, "record": rec, "tombstone": map[string]string{"by": "x"}})
		case r.Method == http.MethodGet && !ok, r.Method == http.MethodDelete && !ok:
			answer(rw, http.StatusNotFound, map[string]string{"error": "not found", "code": "not_found"})
		case r.Method == http.MethodGet:
			answer(rw, http.StatusOK, map[string]any{"record": rec})
		case r.Method == http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			w.records[key] = b
			delete(w.revoked, key)
			w.note("org PUT %s", strings.Split(key, "/")[0])
			answer(rw, http.StatusCreated, map[string]string{})
		case r.Method == http.MethodDelete:
			w.revoked[key] = true
			w.note("org DELETE %s", strings.Split(key, "/")[0])
			answer(rw, http.StatusOK, map[string]string{})
		}
	})
	w.apiURL = serve(&w.apiURL, func(rw http.ResponseWriter, r *http.Request) {
		assert.NotContains(t, r.URL.String(), "s3cret", "an address is logged on the way")
		if no := w.refuse[r.Method+" "+r.URL.Path]; no != nil {
			answer(rw, no.Status, map[string]string{"error": no.Code, "message": no.Message})
			return
		}
		token := strings.TrimPrefix(r.URL.Path, "/v1/vehicles/")
		n, _ := strconv.ParseUint(token, 10, 64)
		switch {
		case r.URL.Path == "/v1/nodes/acme" && r.Header.Get("X-Dimo-Connect-Code") == "s3cret":
			answer(rw, http.StatusOK, map[string]string{"nodeId": "acme", "hostname": "nodes.acme.com", "relayDid": testRelayDID, "address": "https://nodes.acme.com"})
		case strings.HasPrefix(r.URL.Path, "/v1/nodes/"):
			answer(rw, http.StatusNotFound, map[string]string{"error": "unknown-node"})
		case r.URL.Path == "/v1/vehicles":
			out := []connected{}
			for tok, car := range w.links {
				n, _ := strconv.ParseUint(tok, 10, 64)
				out = append(out, connected{TokenID: n, VehicleDID: car, Hostname: "nodes.acme.com", RelayDID: testRelayDID, State: "sending"})
			}
			answer(rw, http.StatusOK, out)
		case r.Method == http.MethodPut:
			var in struct{ NodeID, Code, VehicleDID string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			if s := r.Header.Get("X-Dimo-Session"); s != w.session {
				answer(rw, http.StatusUnauthorized, map[string]string{"error": "sign-in-again", "message": "sign in"})
				return
			}
			if key := "network.dimo.delegation/" + grantKey(testRelayDID, in.VehicleDID); w.records[key] == nil || w.revoked[key] {
				answer(rw, http.StatusConflict, map[string]string{"error": "no-grant", "message": "grant first"})
				return
			}
			w.links[token] = in.VehicleDID
			w.note("relay PUT %s", token)
			answer(rw, http.StatusOK, connected{TokenID: n, VehicleDID: in.VehicleDID, State: "waiting-address", Address: "https://nodes.acme.com"})
		case r.Method == http.MethodDelete:
			assert.Empty(t, r.Header.Get("X-Dimo-Session"))
			if w.links[token] == "" {
				answer(rw, http.StatusNotFound, map[string]string{"error": "not-connected"})
				return
			}
			delete(w.links, token)
			w.note("relay DELETE %s", token)
			rw.WriteHeader(http.StatusNoContent)
		}
	})
	dauth := newAudienceDauth(t, pub)
	w.f, err = newFleet(t.Context(), dir.BaseURL(), dauth.url, w.apiURL, w.orgURL, "", w.out)
	require.NoError(t, err)
	w.f.Session, w.session = "session", "session"
	return w
}

// again is a new run of the program: nothing is remembered but the files.
func (w *relayWorld) again() {
	w.t.Helper()
	f, err := newFleet(w.t.Context(), w.f.Directory.BaseURL(), w.f.dauth, w.apiURL, w.orgURL, "", w.out)
	require.NoError(w.t, err)
	f.Session = "session"
	w.f = f
	w.out.Reset()
}

func (w *relayWorld) took() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := w.writes
	w.writes = nil
	return out
}

func yes(string) bool { return true }

func (w *relayWorld) connect(tokens ...string) error {
	return w.f.connectAll(w.t.Context(), testLink, tokens, yes)
}

// ops is how many operations token's DID has.
func (w *relayWorld) ops(token string) int {
	w.t.Helper()
	recs, err := w.dir.GetLog(w.t.Context(), w.f.book[token].DID)
	require.NoError(w.t, err)
	return len(recs)
}

func (w *relayWorld) address(token string) string {
	w.t.Helper()
	return headOf(w.t, w.dir, w.f.book[token].DID).Services[StorageServiceID].Endpoint
}

func TestRelayConnect(t *testing.T) {
	w := newRelayWorld(t)
	require.NoError(t, w.connect("1", "2"))
	each := func(token string) []string {
		return []string{"org PUT network.dimo.org.vehicleControl", "org PUT network.dimo.delegation", "relay PUT " + token}
	}
	assert.Equal(t, append(each("1"), each("2")...), w.took())
	assert.NotEqual(t, w.f.book["1"].DID, w.f.book["2"].DID)
	for _, token := range []string{"1", "2"} {
		assert.Equal(t, "https://nodes.acme.com", w.address(token))
		assert.Equal(t, 2, w.ops(token), "made, and the address published")
		var g struct {
			Assignee   string
			Permission []struct {
				Target string
				Action []string
			}
		}
		require.NoError(t, json.Unmarshal(w.records["network.dimo.delegation/"+grantKey(testRelayDID, w.f.book[token].DID)], &g))
		assert.Equal(t, testRelayDID, g.Assignee)
		assert.Equal(t, w.f.book[token].DID, g.Permission[0].Target)
		assert.Equal(t, []string{"dimo:telemetry.write"}, g.Permission[0].Action)
	}
	out := w.out.String()
	assert.Equal(t, 1, strings.Count(out, "custody key is stored in"), "warned once")
	assert.Less(t, strings.Index(out, "This makes public that these vehicles use nodes.acme.com."), strings.Index(out, "custody key"))
	assert.NotContains(t, out, "s3cret")

	// Again, from the start: nothing is written but the link, which loses nothing.
	first := w.f.book["1"].DID
	w.again()
	require.NoError(t, w.connect("1", "2"))
	assert.Equal(t, []string{"relay PUT 1", "relay PUT 2"}, w.took())
	assert.Equal(t, 2, w.ops("1"))
	assert.Equal(t, first, w.f.book["1"].DID)
	assert.NotContains(t, w.out.String(), "custody key")
}

// Two runs at once, each with a part of the fleet, keep what the other noted.
func TestVehicleBook(t *testing.T) {
	w := newRelayWorld(t)
	require.NoError(t, w.connect("1"))
	first := w.f
	w.again()
	second := w.f
	require.NoError(t, w.connect("2"))
	w.f = first
	require.NoError(t, w.connect("3"))
	left, err := loadVehicleBook(first.Controller)
	require.NoError(t, err)
	assert.Len(t, left, 3)
	assert.Equal(t, second.book["2"], left["2"])
	info, err := os.Stat(vehicleBookPath(first.Controller))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	files := func() []string {
		out, err := filepath.Glob(filepath.Join(keystoreDir(), "*vehicles*"))
		require.NoError(t, err)
		return out
	}
	assert.Len(t, files(), 1)
	// It is replaced whole, never emptied and written again, which a full disk would
	// leave half done.
	open, err := os.Open(vehicleBookPath(first.Controller))
	require.NoError(t, err)
	defer func() { _ = open.Close() }()
	require.NoError(t, w.connect("4"))
	before, err := io.ReadAll(open)
	require.NoError(t, err)
	assert.NotContains(t, string(before), first.book["4"].DID)
	assert.Contains(t, string(before), first.book["3"].DID)
	assert.Len(t, files(), 1)
}

// A long run outlives the hour a session is good for. The owner's key signs in
// again; a session from a file can't, and the vehicle fails with nothing published.
func TestRelayConnect_SignsInAgain(t *testing.T) {
	w := newRelayWorld(t)
	require.NoError(t, w.connect("1"))
	w.mu.Lock()
	w.session = "session 2"
	w.mu.Unlock()
	err := w.connect("2")
	assert.Error(t, err)
	assert.Contains(t, w.out.String(), "sign-in-again")
	assert.Empty(t, w.address("2"))
	signed := 0
	w.f.SignIn = func(context.Context) (string, error) { signed++; return "session 2", nil }
	require.NoError(t, w.connect("2", "3"))
	assert.Equal(t, 1, signed)
	w.f.SignIn = func(context.Context) (string, error) { signed++; return "never right", nil }
	w.f.Session = "old"
	assert.Error(t, w.connect("4"))
	assert.Equal(t, 2, signed, "once a vehicle")
}

// Nothing is public, and nothing happens at all, before the person says yes.
func TestRelayConnect_AsksFirst(t *testing.T) {
	w := newRelayWorld(t)
	asked := false
	err := w.f.connectAll(t.Context(), testLink, []string{"1"}, func(string) bool {
		asked = true
		assert.Contains(t, w.out.String(), "This makes public that these vehicles use nodes.acme.com. The directory keeps the record after you disconnect.")
		return false
	})
	assert.True(t, asked)
	assert.ErrorContains(t, err, "nothing was changed")
	assert.Empty(t, w.took())
	assert.Empty(t, w.f.book)
	for _, bad := range []string{"", "https://login.dimo.org/connect-node", "acme", "https://login.dimo.org/connect-node#node=acme", "https://login.dimo.org/connect-node#code=old&node=acme", "https://x/#node=../vehicles&code=s3cret", "https://x/#node=acme&code=%zz"} {
		assert.Error(t, w.f.connectAll(t.Context(), bad, []string{"1"}, yes), bad)
	}
	// A code in the query was sent to a web server: a right one is refused too.
	for _, old := range []string{"https://login.dimo.org/connect-node?node=acme&code=s3cret", "https://login.dimo.org/connect-node?code=s3cret#code=s3cret&node=acme"} {
		err := w.f.connectAll(t.Context(), old, []string{"1"}, yes)
		assert.ErrorContains(t, err, "Get a new link")
		assert.NotContains(t, err.Error(), "s3cret")
	}
	assert.Empty(t, w.took())
}

// The relay refuses vehicle 3 of 10: its address stays unpublished, the others go
// through, and the next run finishes it with the DID it already has.
func TestRelayConnect_OneRefused(t *testing.T) {
	w := newRelayWorld(t)
	w.refuse["PUT /v1/vehicles/3"] = &refusal{Status: http.StatusForbidden, Code: "not-owner", Message: "the vehicle belongs to another wallet"}
	var tokens []string
	for i := 1; i <= 10; i++ {
		tokens = append(tokens, strconv.Itoa(i))
	}
	assert.ErrorContains(t, w.connect(tokens...), "1 of 10 vehicles failed")
	assert.Len(t, w.links, 9)
	assert.Contains(t, w.out.String(), "FAILED: the relay: the vehicle belongs to another wallet (not-owner)")
	for _, token := range tokens {
		want := "https://nodes.acme.com"
		if token == "3" {
			want = ""
		}
		assert.Equal(t, want, w.address(token), token)
	}
	car := w.f.book["3"].DID
	delete(w.refuse, "PUT /v1/vehicles/3")
	w.took()
	w.again()
	require.NoError(t, w.connect("3"))
	assert.Equal(t, []string{"relay PUT 3"}, w.took())
	assert.Equal(t, car, w.f.book["3"].DID)
	assert.Equal(t, "https://nodes.acme.com", w.address("3"))
}

func TestRelayConnect_WaitsWhenLimited(t *testing.T) {
	w := newRelayWorld(t)
	waits := noWait(t)
	w.refuse["PUT /v1/vehicles/1"] = &refusal{Status: http.StatusTooManyRequests, Code: "too-many-requests", Message: "wait"}
	assert.Error(t, w.connect("1"))
	assert.Len(t, *waits, maxTries-1)
}

func TestRelayDisconnect(t *testing.T) {
	w := newRelayWorld(t)
	require.NoError(t, w.connect("1", "2"))
	w.took()
	w.again()
	require.NoError(t, w.f.disconnectAll(t.Context(), []string{"1"}))
	assert.Equal(t, []string{"relay DELETE 1", "org DELETE network.dimo.delegation"}, w.took())
	assert.Empty(t, w.address("1"))
	assert.Equal(t, 3, w.ops("1"))
	assert.Equal(t, "https://nodes.acme.com", w.address("2"))
	// Again: nothing is left to do, and nothing fails.
	require.NoError(t, w.f.disconnectAll(t.Context(), []string{"1"}))
	assert.Empty(t, w.took())
	assert.Equal(t, 3, w.ops("1"))

	// Each step is tried, whatever happened to the one before.
	w.refuse["DELETE /v1/vehicles/2"] = &refusal{Status: http.StatusUnauthorized, Code: "unauthorized", Message: "no"}
	w.fail["org DELETE"] = true
	assert.Error(t, w.f.disconnectAll(t.Context(), []string{"2"}))
	assert.Empty(t, w.address("2"), "the address was taken away between the two that failed")
	assert.Contains(t, w.out.String(), "the link is still there")
	assert.Contains(t, w.out.String(), "the grant is still there")

	// The relay lost the link, and the grant is found all the same.
	delete(w.refuse, "DELETE /v1/vehicles/2")
	delete(w.fail, "org DELETE")
	delete(w.links, "2")
	w.again()
	require.NoError(t, w.f.disconnectAll(t.Context(), []string{"2"}))
	assert.Equal(t, []string{"org DELETE network.dimo.delegation"}, w.took())

	// And connected again after that.
	require.NoError(t, w.connect("1"))
	assert.Equal(t, []string{"org PUT network.dimo.delegation", "relay PUT 1"}, w.took())
}

// The car already uses another node, which this command didn't choose.
func TestRelayDisconnect_LeavesAnotherNodesAddress(t *testing.T) {
	w := newRelayWorld(t)
	require.NoError(t, w.connect("1"))
	require.NoError(t, w.f.publish(t.Context(), w.f.book["1"].DID, "https://other.example", ""))
	require.NoError(t, w.f.disconnectAll(t.Context(), []string{"1"}))
	assert.Equal(t, "https://other.example", w.address("1"))
	require.NoError(t, w.f.disconnectAll(t.Context(), []string{"1"}))
	assert.Equal(t, "https://other.example", w.address("1"), "nor when the relay knows nothing of it any more")
}

// The relay deleted the link, and the address couldn't be taken away: the next
// run does that.
func TestRelayDisconnect_AddressLeftBehind(t *testing.T) {
	w := newRelayWorld(t)
	require.NoError(t, w.connect("1"))
	delete(w.links, "1")
	w.again()
	require.NoError(t, w.f.disconnectAll(t.Context(), []string{"1"}))
	assert.Empty(t, w.address("1"))
}

func TestRelayStatus(t *testing.T) {
	w := newRelayWorld(t)
	require.NoError(t, w.f.status(t.Context()))
	assert.Contains(t, w.out.String(), "No vehicles")
	w.links["12"] = "did:dimo:x"
	require.NoError(t, w.f.status(t.Context()))
	assert.Regexp(t, `12 +sending +nodes\.acme\.com +never sent`, w.out.String())
}

func TestPrintable(t *testing.T) {
	assert.Equal(t, `a\nb \x1b[2J\u202e`, printable("a\nb \x1b[2J\u202e"))
	assert.Len(t, printable(strings.Repeat("a", 1000)), 303)
	for host, ok := range map[string]bool{"nodes.acme.com": true, "a": true, "": false, "a b": false, "a\x1b[2J": false, "a/b": false, "a:1": false, "a,x=y:z": false, "A.com": false} {
		assert.Equal(t, ok, plainHostname.MatchString(host), host)
	}
}

func TestTokenIDs(t *testing.T) {
	file := func(s string) string {
		p := filepath.Join(t.TempDir(), "fleet.csv")
		require.NoError(t, os.WriteFile(p, []byte(s), 0o600))
		return p
	}
	many := "100000"
	for i := 100001; i < 100300; i++ {
		many += "," + strconv.Itoa(i)
	}
	for in, want := range map[string][]string{
		"1,2, 3":            {"1", "2", "3"},
		"7":                 {"7"},
		many:                strings.Split(many, ","),
		file("1\n2\n\n2\n"): {"1", "2"},
		file("token_id,plate\n5,AB\n6,\"C,D\"\n"): {"5", "6"},
		file("\ufeff8\r\n9\r\n"):                  {"8", "9"},
	} {
		got, err := tokenIDs(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got)
	}
	for _, bad := range []string{"", "x", "0", "-1", "1,x", "./missing.csv", "missing.csv", file(""), file("id\n1\nx\n"), file("id\n"), "9223372036854775808"} {
		_, err := tokenIDs(bad)
		assert.Error(t, err, bad)
	}
}

func TestOnlyController(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	_, err := onlyController()
	assert.ErrorContains(t, err, "-controller")
	key := func() *ecdsa.PrivateKey { k, _, err := newKey(); require.NoError(t, err); return k }
	person, car := "did:dimo:"+strings.Repeat("a", 24), "did:dimo:"+strings.Repeat("b", 24)
	require.NoError(t, SaveKey(person, key()))
	require.NoError(t, SaveDPoPKey(person, key()))
	require.NoError(t, SaveKey(car, key()))
	o, _, err := newCommitment(person, 0, false)
	require.NoError(t, err)
	require.NoError(t, SaveOpening(car, o))
	got, err := onlyController()
	require.NoError(t, err)
	assert.Equal(t, person, got)
	require.NoError(t, SaveKey("did:dimo:"+strings.Repeat("c", 24), key()))
	_, err = onlyController()
	assert.ErrorContains(t, err, "2 that could")
}

// The wallet signs dex's challenge as a wallet does, for the relay's client.
func TestWalletSession(t *testing.T) {
	// A well-known test key (Hardhat's first), and its address.
	const key, address = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80", "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
	const challenge = "login.dimo.org wants you to sign in\nNonce: 1"
	dex := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.NoError(t, r.ParseForm())
		assert.Equal(t, "node-relay", r.Form.Get("client_id"))
		assert.Equal(t, "https://login.dimo.org", r.Form.Get("domain"))
		switch r.URL.Path {
		case "/auth/web3/generate_challenge":
			assert.Equal(t, address, r.Form.Get("address"))
			assert.Equal(t, "openid email", r.Form.Get("scope"))
			assert.Equal(t, testRelayDID, r.Form.Get("nonce"))
			_ = json.NewEncoder(w).Encode(map[string]string{"state": "st", "challenge": challenge})
		case "/auth/web3/submit_challenge":
			assert.Equal(t, "st", r.Form.Get("state"))
			sig, err := hex.DecodeString(strings.TrimPrefix(r.Form.Get("signature"), "0x"))
			if !assert.NoError(t, err) || !assert.Len(t, sig, 65) {
				return
			}
			pub, _, err := k1ecdsa.RecoverCompact(append([]byte{sig[64]}, sig[:64]...), personalHash(challenge))
			if assert.NoError(t, err) {
				assert.Equal(t, address, walletAddress(pub))
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "tok"})
		}
	}))
	defer dex.Close()
	path := filepath.Join(t.TempDir(), "owner.key")
	require.NoError(t, os.WriteFile(path, []byte(key+"\n"), 0o600))
	hc := &http.Client{Timeout: 5 * time.Second}
	got, err := walletSession(t.Context(), hc, dex.URL, "https://login.dimo.org", path, testRelayDID)
	require.NoError(t, err)
	assert.Equal(t, "tok", got)

	require.NoError(t, os.Chmod(path, 0o644))
	_, err = walletSession(t.Context(), hc, dex.URL, "https://login.dimo.org", path, testRelayDID)
	assert.Error(t, err, "a key others may read")
	require.NoError(t, os.WriteFile(path, []byte("hunter2"), 0o600))
	require.NoError(t, os.Chmod(path, 0o600))
	_, err = walletSession(t.Context(), hc, dex.URL, "https://login.dimo.org", path, testRelayDID)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "hunter2")
}
