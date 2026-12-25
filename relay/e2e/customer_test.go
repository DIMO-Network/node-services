package e2e

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.step.sm/crypto/minica"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/DIMO-Network/node-services/did-directory/pkg/signin"
)

// sharedDauthDID is the DID every node's dauth calls the org host as.
const sharedDauthDID = "did:dimo:dauth"

// customer is what makes the rig's node a customer's: the org host knows it only
// from its issuer registry, and holds it to a rate.
type customer struct {
	rps, burst int    // the node's rate at the org host
	grantTTL   string // how long its din remembers a grant

	relayAsks time.Duration // how often the relay asks for each grant; 0 is as in production

	web   *minica.CA // the public CA
	roots string     // its root, in a file
	dauth string     // where the node's dauth listens
	admin identity   // node-control's DID
	front *front     // before the org host
	log   *output    // the org host's

	dinEnv []string // of its din, over the rig's
}

func newCustomer(t *testing.T, rps, burst int, grantTTL string) *customer {
	t.Helper()
	web := must(minica.New(minica.WithName("web")))
	return &customer{rps: rps, burst: burst, grantTTL: grantTTL, web: web, dauth: "127.0.0.1:" + port(t),
		roots: file(t, "roots.pem", pemOf("CERTIFICATE", web.Root.Raw))}
}

// dialEnv is where org-host-dials connects for a registered node's key set.
const dialEnv = "E2E_JWKS_DIAL"

// orgHostThatDials builds the org host with one line changed: it fetches a
// registered node's key set from the address in dialEnv, whatever the name in the
// URL. The real one refuses every address a test can listen on (its own tests
// cover that). All else about the fetch is the program's own.
func orgHostThatDials(dir string) (*exec.Cmd, error) {
	auth, err := filepath.Abs(repo + "/did-directory/internal/orghost/auth.go")
	if err != nil {
		return nil, err
	}
	src, err := os.ReadFile(auth)
	if err != nil {
		return nil, err
	}
	for from, to := range map[string]string{
		"DialContext:       (&net.Dialer{Timeout: jwksFetchTimeout, Control: control}).DialContext,": `DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, network, os.Getenv("` + dialEnv + `"))
			},`,
		"\t\"net/http\"\n": "\t\"net/http\"\n\t\"os\"\n",
	} {
		if bytes.Count(src, []byte(from)) != 1 {
			return nil, fmt.Errorf("%s: want one %q", auth, from)
		}
		src = bytes.Replace(src, []byte(from), []byte(to), 1)
	}
	changed, overlay := filepath.Join(dir, "auth.go.txt"), filepath.Join(dir, "overlay.json")
	b, err := json.Marshal(map[string]map[string]string{"Replace": {auth: changed}})
	if err := errors.Join(err, os.WriteFile(changed, src, 0o600), os.WriteFile(overlay, b, 0o600)); err != nil {
		return nil, err
	}
	cmd := exec.Command("go", "build", "-C", repo, "-overlay", overlay, "-o", filepath.Join(dir, "org-host-dials"), "./did-directory/cmd/org-host")
	cmd.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=1")
	return cmd, nil
}

// front passes requests on to the org host and remembers those for /authorize.
type front struct {
	*httptest.Server
	mu    sync.Mutex
	asked []question
}

type question struct {
	at, answered time.Time
	issuer, sub  string // of the token
	caller       string
	vehicle      string
	status       int
	retryAfter   time.Duration
}

func newFront(t *testing.T, target string) *front {
	t.Helper()
	f := &front{}
	proxy := httputil.NewSingleHostReverseProxy(must(url.Parse(target)))
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/authorize" {
			proxy.ServeHTTP(w, r)
			return
		}
		q := question{at: time.Now()}
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(b))
		var body struct{ Caller, Vehicle string }
		_ = json.Unmarshal(b, &body)
		var claims struct{ Iss, Sub string }
		if parts := strings.Split(r.Header.Get("Authorization"), "."); len(parts) == 3 {
			c, _ := base64.RawURLEncoding.DecodeString(parts[1])
			_ = json.Unmarshal(c, &claims)
		}
		rec := httptest.NewRecorder()
		proxy.ServeHTTP(rec, r)
		q.answered, q.issuer, q.sub, q.caller, q.vehicle, q.status = time.Now(), claims.Iss, claims.Sub, body.Caller, body.Vehicle, rec.Code
		if s, err := strconv.Atoi(rec.Header().Get("Retry-After")); err == nil {
			q.retryAfter = time.Duration(s) * time.Second
		}
		f.mu.Lock()
		f.asked = append(f.asked, q)
		f.mu.Unlock()
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	t.Cleanup(f.Close)
	return f
}

// questions are those answered so far.
func (f *front) questions() []question {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]question{}, f.asked...)
}

// reach is the environment in which a program reaches the node's dauth by its name
// and trusts the public CA. It reaches nothing else over HTTPS.
func (c *customer) reach(t *testing.T) []string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "dauth."+hostname+":443" { // so nothing leaves this machine
			http.Error(w, "no", http.StatusBadGateway)
			return
		}
		up, err := net.Dial("tcp", c.dauth)
		if err != nil {
			http.Error(w, "no", http.StatusBadGateway)
			return
		}
		down, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = io.WriteString(down, "HTTP/1.1 200 OK\r\n\r\n")
		go func() { _, _ = io.Copy(up, down); _ = up.Close() }()
		go func() { _, _ = io.Copy(down, up); _ = down.Close() }()
	}))
	t.Cleanup(s.Close)
	return []string{"HTTPS_PROXY=" + s.URL, "SSL_CERT_FILE=" + c.roots}
}

// register puts the node in the org host's registry, as node-control does.
func (c *customer) register(t *testing.T, d *dimo, base, din string) {
	t.Helper()
	status, _, body := d.send(t, c.admin, http.DefaultClient, d.dauth, "read write", http.MethodPut, d.orgHost, "/admin/issuers/acme",
		map[string]any{"dauthIssuer": base + "/signin", "jwksURL": base + "/signin/keys", "issuerDIDs": []string{sharedDauthDID, din}})
	require.Equal(t, http.StatusOK, status, body)
}

// send signs in as who at dauth, and makes one request with that token to
// host+path.
func (d *dimo) send(t *testing.T, who identity, hc *http.Client, dauth, scope, method, host, path string, body any) (int, http.Header, string) {
	t.Helper()
	audience := host
	if path == "/exchange" { // a dauth's, whose tokens name it
		audience += path
	}
	tok, err := signin.SignIn(t.Context(), signin.Request{Dauth: dauth, DID: who.DID, Key: who.Key, Audience: []string{audience}, Scope: scope, HTTP: hc})
	require.NoError(t, err)
	proof := must(must(dpop.NewKey(who.Key)).Proof(method, host+path, tok.Token, time.Now()))
	req := must(http.NewRequestWithContext(t.Context(), method, host+path, bytes.NewReader(must(json.Marshal(body)))))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", dpop.TokenType+" "+tok.Token)
	req.Header.Set(dpop.HeaderName, proof)
	resp, err := hc.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, resp.Header, string(must(io.ReadAll(resp.Body)))
}

// exchange asks the node's own dauth for an access token.
func (r *rig) exchange(who identity, grant, vehicle, ability string) (int, http.Header, string) {
	r.t.Helper()
	base := "https://dauth." + hostname
	return r.send(r.t, who, r.node.client(30*time.Second), base, "read", http.MethodPost, base, "/exchange",
		map[string]any{"grant": grant, "vehicle": vehicle, "abilities": []string{ability}})
}

func (c *cli) must(who, audience, method, path string, body any, headers map[string]string, want int) {
	c.t.Helper()
	status, got := c.call(who, audience, "write", method, path, body, headers)
	require.Equal(c.t, want, status, got)
}

// connect creates n cars of person's, tokens token to token+n-1, and connects
// them to the node.
func (r *rig) connect(c *cli, person string, n int) []string {
	r.t.Helper()
	session := map[string]string{"X-Dimo-Session": r.dex.session("node-relay", wallet, person)}
	var cars []string
	for i := range n {
		r.w.SetOwner(uint64(token+i), wallet)
		car := c.create("--controller", person)
		cars = append(cars, car)
		opening := must(os.ReadFile(filepath.Join(c.home, ".dimo", "keys", strings.TrimPrefix(car, "did:dimo:")+".control.json")))
		c.must(person, r.orgHost, http.MethodPut, "/orgs/"+person+"/network.dimo.org.vehicleControl/"+car, json.RawMessage(opening), nil, http.StatusCreated)
		c.must(person, r.orgHost, http.MethodPut, fmt.Sprintf("/orgs/%s/network.dimo.delegation/relay-%d", person, i), grantOf(r.t, person, r.relay.DID, car, "telemetry:write"), nil, http.StatusCreated)
		c.must(person, r.api, http.MethodPut, fmt.Sprintf("/v1/vehicles/%d", token+i), map[string]string{"nodeId": "acme", "code": "code", "vehicleDid": car}, session, http.StatusOK)
		c.run("update", "--did", car, "--service", "dimo_storage=DimoStorageNode:"+address)
	}
	require.Eventually(r.t, func() bool {
		status, body := c.call(person, r.api, "read", http.MethodGet, "/v1/vehicles", nil, nil)
		return status == http.StatusOK && strings.Count(body, `"state":"sending"`) == n
	}, 60*time.Second, 200*time.Millisecond)
	time.Sleep(6 * time.Second) // the node's worker runs since the first car, and reads the links again every second
	return cars
}

// hold gives to, from from, an ability over vehicle that is then to's alone. It
// takes somebody's second approval. It returns the grant's URI.
func (r *rig) hold(c *cli, from, to, vehicle, ability string) string {
	t := r.t
	t.Helper()
	now := time.Now().Add(-time.Second).UTC().Truncate(time.Second)
	rec := &delegation.Record{Type: delegation.TypeDelegation, From: from, To: to, Covers: delegation.Covers{Vehicle: vehicle}, Abilities: []string{ability}, Exclusive: []string{ability},
		Validity: delegation.Window{From: &now}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: now}
	second := r.identity(t)
	role := &delegation.Record{Type: delegation.TypeRole, From: from, To: second.DID, Covers: delegation.Covers{Inherit: true}, Abilities: []string{"delegation:create"},
		Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: now}
	c.must(from, r.orgHost, http.MethodPut, "/orgs/"+from+"/network.dimo.org.role/second", json.RawMessage(must(odrl.Marshal(role, ""))), nil, http.StatusCreated)
	status, body := c.call(from, r.orgHost, "write", http.MethodPut, "/orgs/"+from+"/network.dimo.delegation/hold", json.RawMessage(must(odrl.Marshal(rec, ""))), nil)
	require.Equal(t, http.StatusAccepted, status, body)
	var waits struct{ Pending, URI string }
	require.NoError(t, json.Unmarshal([]byte(body), &waits))
	status, _, body = r.send(t, second, http.DefaultClient, r.dauth, "approve", http.MethodPost, r.orgHost, "/orgs/"+from+"/pending/"+waits.Pending+"/approve", nil)
	require.Equal(t, http.StatusCreated, status, body)
	return waits.URI
}

var noGrant = regexp.MustCompile(`node_relay_events_total\{[^}]*"no_grant"[^}]*\} (\d+)`)

// dropped is how many events the relay gave up because the node said, of those
// events, that there is no grant.
func (r *rig) dropped() int {
	r.t.Helper()
	rec := httptest.NewRecorder()
	r.ops.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	n := 0
	for _, m := range noGrant.FindAllStringSubmatch(rec.Body.String(), -1) {
		n += must(strconv.Atoi(m[1]))
	}
	return n
}

// A customer's node asks DIMO's org host by itself, under its own dauth: for its
// users, about a car that somebody holds, and for its din, about the cars a relay
// sends it.
func TestCustomerNode(t *testing.T) {
	customer := newCustomer(t, 20, 40, "1s")
	r := newRigOf(t, customer)
	c := &cli{t: t, d: r.dimo, home: t.TempDir()}
	person := c.create("--org-host", r.orgHost)
	cars := r.connect(c, person, 2)
	here := &cli{t: t, d: &dimo{directory: r.directory, dauth: "https://dauth." + hostname}, home: c.home, env: customer.reach(t)}

	const lock = "command:lock"
	mine := []string{"exchange", "--did", person, "--vehicle", cars[0], "--abilities", lock}
	here.run(mine...) // nobody holds it yet
	renter := r.identity(t)
	held := r.hold(c, person, renter.DID, cars[0], lock)
	// A stranger claims the same car, in a repository of their own.
	other := &cli{t: t, d: r.dimo, home: t.TempDir()}
	stranger := other.create("--org-host", r.orgHost)
	friend := r.identity(t)
	claimed := r.hold(other, stranger, friend.DID, cars[0], lock)

	status, _, body := r.exchange(renter, held, cars[0], lock)
	require.Equal(t, http.StatusOK, status, body)
	out, err := here.try(mine...)
	require.Error(t, err)
	assert.Contains(t, out, "exclusive_hold", "the controller waits for the holder")
	status, _, body = r.exchange(friend, claimed, cars[0], lock)
	assert.Equal(t, http.StatusForbidden, status, body)

	// The relay's events come in all the same, and each car's by its own grant.
	produceFor(t, r.kafka, token, 1)
	produceFor(t, r.kafka, token+1, 2)
	r.arrives(cars[0], 1)
	r.arrives(cars[1], 2)
	before := r.dropped()
	c.must(person, r.orgHost, http.MethodDelete, "/orgs/"+person+"/network.dimo.delegation/relay-1", nil, nil, http.StatusOK)
	time.Sleep(40 * time.Second) // the relay takes a refusal so soon after a car was connected for an old answer
	for i := range 5 {
		produceFor(t, r.kafka, token, float64(10+i))
		produceFor(t, r.kafka, token+1, float64(20+i))
	}
	r.arrives(cars[0], 1, 10, 11, 12, 13, 14)
	assert.Eventually(t, func() bool { return r.dropped() == before+5 }, 30*time.Second, 100*time.Millisecond, "the node named the other car's events")
	assert.Equal(t, []float64{2}, r.speeds(cars[1]))

	c.must(person, r.orgHost, http.MethodDelete, "/orgs/"+person+"/network.dimo.delegation/hold", nil, nil, http.StatusOK)
	here.run(mine...)

	subs := map[string]bool{}
	for _, q := range customer.front.questions() {
		assert.Equal(t, "https://dauth."+hostname+"/signin", q.issuer)
		subs[q.sub] = true
	}
	assert.Equal(t, map[string]bool{sharedDauthDID: true, r.node.din.DID: true}, subs)
	for _, who := range []string{person, renter.DID, friend.DID, r.relay.DID} {
		assert.Regexp(t, `"node":"acme".*"caller":"`+who+`"`, customer.log.String(), "the org host says which node asked about whom")
	}
}

// A customer's node goes on taking a car's events after its driver took the
// permission back: its din remembers a yes for a day. The relay asks by itself, stops,
// and goes on when the permission is given again, without what the car sent meanwhile.
func TestNodeThatDoesNotAsk(t *testing.T) {
	customer := newCustomer(t, 20, 40, "24h")
	customer.relayAsks = time.Second
	r := newRigOf(t, customer)
	c := &cli{t: t, d: r.dimo, home: t.TempDir()}
	person := c.create("--org-host", r.orgHost)
	cars := r.connect(c, person, 2)
	before := r.dropped() // by the tests before this one
	produceFor(t, r.kafka, token, 1)
	produceFor(t, r.kafka, token+1, 2)
	r.arrives(cars[0], 1)
	r.arrives(cars[1], 2)

	c.must(person, r.orgHost, http.MethodDelete, "/orgs/"+person+"/network.dimo.delegation/relay-1", nil, nil, http.StatusOK)
	require.Eventually(t, func() bool {
		_, body := c.call(person, r.api, "read", http.MethodGet, "/v1/vehicles", nil, nil)
		return strings.Contains(body, `"state":"stopped","reason":"no-grant"`) && strings.Contains(body, `"state":"sending"`)
	}, 30*time.Second, 200*time.Millisecond)
	time.Sleep(2 * time.Second)
	produceFor(t, r.kafka, token, 3)
	produceFor(t, r.kafka, token+1, 4)
	r.arrives(cars[0], 1, 3)

	c.must(person, r.orgHost, http.MethodPut, "/orgs/"+person+"/network.dimo.delegation/relay-again", grantOf(t, person, r.relay.DID, cars[1], "telemetry:write"), nil, http.StatusCreated)
	require.Eventually(t, func() bool {
		_, body := c.call(person, r.api, "read", http.MethodGet, "/v1/vehicles", nil, nil)
		return strings.Count(body, `"state":"sending"`) == 2
	}, 30*time.Second, 200*time.Millisecond)
	time.Sleep(2 * time.Second)
	produceFor(t, r.kafka, token+1, 5)
	r.arrives(cars[1], 2, 5)
	assert.Equal(t, before, r.dropped(), "the node never said that there is no grant")
}

// A customer's node with more cars than its rate at the org host lets it ask about
// at once: its din and its dauth wait as they are told, and no event is lost.
func TestLimitedNodeBacksOff(t *testing.T) {
	customer := newCustomer(t, 1, 1, "1m")
	r := newRigOf(t, customer)
	c := &cli{t: t, d: r.dimo, home: t.TempDir()}
	person := c.create("--org-host", r.orgHost)
	const n = 6
	cars := r.connect(c, person, n)
	for _, round := range []int{10, 20} {
		for i := range n {
			produceFor(t, r.kafka, token+i, float64(round+i))
		}
	}
	for i, car := range cars {
		r.arrives(car, float64(10+i), float64(20+i))
	}

	limited := 0
	last := map[string]question{}
	for _, q := range customer.front.questions() {
		if q.sub != r.node.din.DID || q.caller != r.relay.DID {
			continue
		}
		if p, ok := last[q.vehicle]; ok && p.status == http.StatusTooManyRequests {
			assert.GreaterOrEqual(t, q.at.Sub(p.answered), p.retryAfter, "asked again before the time the org host gave")
		}
		last[q.vehicle] = q
		if q.status == http.StatusTooManyRequests {
			limited++
			assert.GreaterOrEqual(t, q.retryAfter, time.Second)
		} else {
			assert.Equal(t, http.StatusOK, q.status)
		}
	}
	t.Logf("the org host turned din away %d times over %d cars", limited, len(last))
	assert.Positive(t, limited)

	// Its users hear that it is busy, for how long, and not that they may not.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		status, header, body := r.exchange(r.identity(t), "", cars[0], "command:lock")
		if status == http.StatusServiceUnavailable {
			wait, err := strconv.Atoi(header.Get("Retry-After"))
			require.NoError(t, err, body)
			assert.True(t, wait >= 1 && wait <= 60, "%d", wait)
			return
		}
		require.Equal(t, http.StatusForbidden, status, body)
	}
	t.Error("the node's dauth was never limited")
}
