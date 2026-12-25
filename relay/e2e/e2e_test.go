package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	_ "github.com/duckdb/duckdb-go/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kfake"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/odrl"
	"github.com/DIMO-Network/node-services/did-directory/pkg/relaycert"
	"github.com/DIMO-Network/node-services/internal/pgtest"

	"github.com/DIMO-Network/node-services/relay/internal/app"
	"github.com/DIMO-Network/node-services/relay/internal/nodes"
	"github.com/DIMO-Network/node-services/relay/internal/worldtest"
)

const (
	contract = "0xbA5738a18d83D41847dfFbDC6101d37C69c9B0cF"
	signals  = "topic.device.signals"
	events   = "topic.device.events"
	token    = 4242
	address  = "https://" + hostname
)

var wallet = worldtest.Wallet(7)

// dex issues DIMO sessions.
type dex struct {
	*httptest.Server
	key *rsa.PrivateKey
}

func newDex(t *testing.T) *dex {
	t.Helper()
	d := &dex{key: must(rsa.GenerateKey(rand.Reader, 2048))}
	b64 := base64.RawURLEncoding.EncodeToString
	address, nonce := "", ""
	d.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/web3/generate_challenge": // dimocli's own tests check what the wallet signs
			address, nonce = r.FormValue("address"), r.FormValue("nonce")
			_ = json.NewEncoder(w).Encode(map[string]string{"state": "s", "challenge": "sign in"})
			return
		case "/auth/web3/submit_challenge":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": d.session(r.FormValue("client_id"), address, nonce)})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "k",
			"n": b64(d.key.N.Bytes()), "e": b64(big.NewInt(int64(d.key.E)).Bytes())}}})
	}))
	t.Cleanup(d.Close)
	return d
}

// session is wallet's for the client audience, asked for with nonce.
func (d *dex) session(audience, wallet, nonce string) string {
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": d.URL, "aud": audience, "nonce": nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "ethereum_address": wallet})
	tok.Header["kid"] = "k"
	return must(tok.SignedString(d.key))
}

// cli runs dimocli with a keystore of its own.
type cli struct {
	t    *testing.T
	d    *dimo
	home string
	env  []string
}

func (c *cli) run(args ...string) string {
	c.t.Helper()
	out, err := c.try(args...)
	require.NoError(c.t, err, "dimocli %s\n%s", args[0], out)
	return out
}

func (c *cli) try(args ...string) (string, error) {
	cmd := exec.Command(filepath.Join(bin, "dimocli"), args...)
	cmd.Env = append([]string{"HOME=" + c.home, "PATH=" + os.Getenv("PATH"), "DIRECTORY_URL=" + c.d.directory, "DAUTH_URL=" + c.d.dauth}, c.env...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

var created = regexp.MustCompile(`DID created: (did:dimo:[a-z2-7]{24})`)

func (c *cli) create(args ...string) string {
	c.t.Helper()
	m := created.FindStringSubmatch(c.run(append([]string{"create"}, args...)...))
	require.NotNil(c.t, m)
	return m[1]
}

// call sends one request as did, for audience.
func (c *cli) call(did, audience, scope, method, path string, body any, headers map[string]string) (int, string) {
	c.t.Helper()
	tok := c.run("signin", "--did", did, "--audience", audience, "--scope", scope)
	proof := c.run("dpop", "--did", did, "--token", tok, "--method", method, "--url", audience+path)
	req := must(http.NewRequest(method, audience+path, bytes.NewReader(must(json.Marshal(body)))))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", proof)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(c.t, err)
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, string(must(io.ReadAll(resp.Body)))
}

// grantOf is a grant of one ability over one vehicle, as it goes to the org host.
func grantOf(t *testing.T, from, to, vehicle, ability string) json.RawMessage {
	t.Helper()
	now := time.Now().Add(-time.Second).UTC().Truncate(time.Second)
	rec := &delegation.Record{Type: delegation.TypeDelegation, From: from, To: to, Covers: delegation.Covers{Vehicle: vehicle}, Abilities: []string{ability},
		Validity: delegation.Window{From: &now}, Redelegate: delegation.Redelegate{Mode: delegation.RedelegateNone}, CreatedAt: now}
	if ability == "telemetry:read" {
		rec.DataWindow.From = &now
	}
	b, err := odrl.Marshal(rec, "")
	require.NoError(t, err)
	return b
}

func produce(t *testing.T, k *kgo.Client, speed float64) {
	t.Helper()
	produceFor(t, k, token, speed)
}

func produceFor(t *testing.T, k *kgo.Client, token int, speed float64) {
	t.Helper()
	key := fmt.Sprintf("did:erc721:137:%s:%d", contract, token)
	now := time.Now()
	h := cloudevent.CloudEventHeader{SpecVersion: "1.0", ID: rand.Text(), Source: "0xConnection", Producer: "did:erc721:137:0x9c94C395cBcBDe662235E0A9d3bB87Ad708561BA:7",
		Subject: key, Time: now, Type: cloudevent.TypeSignals, DataContentType: "application/json", DataVersion: "v1"}
	v := must(json.Marshal(vss.PackSignals(h, []vss.Signal{{Data: vss.SignalData{Timestamp: now, Name: "speed", ValueNumber: speed}}})))
	require.NoError(t, k.ProduceSync(t.Context(), &kgo.Record{Topic: signals, Key: []byte(key), Value: v}).FirstErr())
}

// rig is everything, with the relay running in this process.
type rig struct {
	*dimo
	t     *testing.T
	node  *node
	w     *worldtest.World
	dex   *dex
	relay identity
	api   string
	ops   http.Handler
	kafka *kgo.Client
	lake  *sql.DB
}

func postgresDB(t *testing.T) string { return pgtest.URL(t) }

func newRig(t *testing.T) *rig {
	t.Helper()
	return newRigOf(t, nil)
}

// newRigOf is newRig with the node a customer's.
func newRigOf(t *testing.T, c *customer) *rig {
	t.Helper()
	db, catalog := postgresDB(t), postgresDB(t)
	r := &rig{t: t, dimo: startDirectory(t), w: worldtest.New(t), dex: newDex(t)}
	r.relay = r.identity(t)
	din := r.identity(t, "din."+hostname) // as the node's own create makes it
	listener := httptest.NewUnstartedServer(nil)
	r.api = "http://" + listener.Listener.Addr().String()
	if c != nil {
		c.admin = r.identity(t)
	}
	r.start(t, din.DID, r.api, c)
	r.node = r.startNode(t, din, r.relay.DID, catalog, c)
	r.w.SetNodes(worldtest.Node{ID: "acme", Hostname: hostname, ConnectCode: "code"})
	r.w.SetOwner(token, wallet)

	cluster := must(kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(4, signals, events)))
	t.Cleanup(cluster.Close)
	r.kafka = must(kgo.NewClient(kgo.SeedBrokers(cluster.ListenAddrs()...)))
	t.Cleanup(r.kafka.Close)

	log := &output{}
	ctx, cancel := context.WithCancel(context.Background())
	opts := []app.Option{app.WithConn(func(i nodes.Info, id relaycert.Identity) *nodes.Conn {
		c := nodes.NewConn(i.Hostname, id, slog.New(slog.NewTextHandler(log, nil)))
		c.HTTP = r.node.client
		return c
	})}
	if c != nil && c.relayAsks > 0 {
		opts = append(opts, app.WithGrantsEvery(c.relayAsks))
	}
	a, err := app.New(ctx, app.Settings{
		BaseURL: r.api, RelayDID: r.relay.DID, SigningKey: keyPEM(r.relay.Key), DatabaseURL: db, KafkaBrokers: cluster.ListenAddrs(),
		SignalsTopic: signals, EventsTopic: events, NodeControlURL: r.w.NodeControl.URL, IdentityURL: r.w.Identity.URL, DirectoryURL: r.directory,
		OrgHostURL: r.orgHost, DauthURL: r.dauth, SessionIssuer: r.dex.URL, SessionJWKSURL: r.dex.URL, SessionClient: "node-relay",
		ChainID: 137, VehicleAddress: contract, MaxPerNode: 10, MaxTotal: 10,
	}, slog.New(slog.NewTextHandler(log, nil)), opts...)
	require.NoError(t, err)
	r.ops = a.Ops
	listener.Config.Handler = a.API
	listener.Start()
	t.Cleanup(listener.Close)
	done := make(chan struct{})
	go func() { defer close(done); a.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		if t.Failed() {
			t.Logf("node-relay:\n%s", log)
		}
	})
	require.Eventually(t, func() bool {
		rec := httptest.NewRecorder()
		a.Ops.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
		return rec.Code == http.StatusOK
	}, 30*time.Second, 50*time.Millisecond)

	// The node's lake, read as another process does.
	r.lake = must(sql.Open("duckdb", ""))
	t.Cleanup(func() { _ = r.lake.Close() })
	for _, q := range []string{"INSTALL ducklake", "LOAD ducklake", "INSTALL postgres", "LOAD postgres",
		"ATTACH 'ducklake:postgres:" + catalog + "' AS lake (READ_ONLY)"} {
		_, err := r.lake.ExecContext(t.Context(), q)
		require.NoError(t, err, q)
	}
	return r
}

// speeds is what the node stored of vehicle.
func (r *rig) speeds(vehicle string) []float64 {
	r.t.Helper()
	rows, err := r.lake.QueryContext(r.t.Context(), `SELECT data FROM lake.raw_events WHERE subject = ? AND source = ? ORDER BY "time"`, vehicle, r.relay.DID)
	require.NoError(r.t, err)
	defer func() { _ = rows.Close() }()
	out := []float64{}
	for rows.Next() {
		var data string
		require.NoError(r.t, rows.Scan(&data))
		var d struct{ Signals []struct{ Value float64 } }
		require.NoError(r.t, json.Unmarshal([]byte(data), &d))
		out = append(out, d.Signals[0].Value)
	}
	require.NoError(r.t, rows.Err())
	return out
}

func (r *rig) arrives(vehicle string, want ...float64) {
	r.t.Helper()
	if !assert.Eventually(r.t, func() bool { return assert.ObjectsAreEqual(want, r.speeds(vehicle)) }, 60*time.Second, 200*time.Millisecond) {
		r.t.Fatalf("the node has %v, want %v", r.speeds(vehicle), want)
	}
}

func (r *rig) state(c *cli, person, state string) {
	r.t.Helper()
	require.Eventually(r.t, func() bool {
		status, body := c.call(person, r.api, "read", http.MethodGet, "/v1/vehicles", nil, nil)
		return status == http.StatusOK && strings.Contains(body, `"state":"`+state+`"`)
	}, 30*time.Second, 200*time.Millisecond, state)
}

// A vehicle is connected, sends, and is disconnected.
func TestConnectSendDisconnect(t *testing.T) {
	r := newRig(t)
	c := &cli{t: t, d: r.dimo, home: t.TempDir()}
	person := c.create("--org-host", r.orgHost)
	car := c.create("--controller", person)
	opening, err := os.ReadFile(filepath.Join(c.home, ".dimo", "keys", strings.TrimPrefix(car, "did:dimo:")+".control.json"))
	require.NoError(t, err)
	status, body := c.call(person, r.orgHost, "write", http.MethodPut, "/orgs/"+person+"/network.dimo.org.vehicleControl/"+car, json.RawMessage(opening), nil)
	require.Equal(t, http.StatusCreated, status, body)

	path, put := fmt.Sprintf("/v1/vehicles/%d", token), map[string]string{"nodeId": "acme", "code": "code", "vehicleDid": car}
	session := map[string]string{"X-Dimo-Session": r.dex.session("node-relay", wallet, person)}
	status, body = c.call(person, r.api, "write", http.MethodPut, path, put, session)
	require.Equal(t, http.StatusConflict, status, body)
	require.Contains(t, body, "no-grant")

	status, body = c.call(person, r.orgHost, "write", http.MethodPut, "/orgs/"+person+"/network.dimo.delegation/relay", grantOf(t, person, r.relay.DID, car, "telemetry:write"), nil)
	require.Equal(t, http.StatusCreated, status, body)

	produce(t, r.kafka, 1) // before connecting
	status, body = c.call(person, r.api, "write", http.MethodPut, path, put, session)
	require.Equal(t, http.StatusOK, status, body)
	require.Contains(t, body, `"state":"waiting-address"`)
	require.Contains(t, body, `"address":"`+address+`"`)
	produce(t, r.kafka, 2) // connected, not published

	c.run("update", "--did", car, "--service", "dimo_storage=DimoStorageNode:"+address)
	r.state(c, person, "sending")
	time.Sleep(10 * time.Millisecond)
	produce(t, r.kafka, 3)
	produce(t, r.kafka, 4)
	r.arrives(car, 3, 4)

	// The address is taken away, and it stops.
	c.run("update", "--did", car, "--service", "dimo_storage=DimoStorageNode:https://elsewhere.example")
	r.state(c, person, "elsewhere")
	time.Sleep(6 * time.Second)
	produce(t, r.kafka, 5)
	c.run("update", "--did", car, "--service", "dimo_storage=DimoStorageNode:"+address)
	r.state(c, person, "sending")
	time.Sleep(6 * time.Second) // the node's worker is running already, and reads the links again every second
	produce(t, r.kafka, 6)
	r.arrives(car, 3, 4, 6)

	status, body = c.call(person, r.api, "write", http.MethodDelete, path, nil, nil)
	require.Equal(t, http.StatusNoContent, status, body)
	produce(t, r.kafka, 7)
	time.Sleep(3 * time.Second)
	assert.Equal(t, []float64{3, 4, 6}, r.speeds(car))
}

// A fleet's way: one command connects its vehicles, and one stops them.
func TestDimocli(t *testing.T) {
	r := newRig(t)
	c := &cli{t: t, d: r.dimo, home: t.TempDir(), env: []string{"NODE_RELAY_URL=" + r.api, "DIMO_AUTH_URL=" + r.dex.URL}}
	c.create("--org-host", r.orgHost)
	key := file(t, "owner.key", []byte("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")) // Hardhat's first test key
	r.w.SetOwner(token, "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266")
	fleet := file(t, "fleet.csv", []byte(fmt.Sprintf("token_id,name\n%d,van\n99,not ours\n", token)))
	connect := []string{"relay", "connect", "-connect-url", "https://login.dimo.org/connect-node#code=code&node=acme", "-token-ids", fleet, "-owner-key-file", key}

	out, err := c.try(connect...) // and nobody answers the question
	require.Error(t, err)
	assert.Contains(t, out, "nothing was changed")
	assert.NotContains(t, out, "custody")

	out, err = c.try(append(connect, "-yes")...)
	require.Error(t, err)
	assert.Contains(t, out, "1 of 2 vehicles failed")
	assert.Contains(t, out, "not-owner")
	car := regexp.MustCompile(strconv.Itoa(token) + ` +connected to ` + regexp.QuoteMeta(hostname) + ` as (did:dimo:[a-z2-7]{24})`).FindStringSubmatch(out)
	require.NotNil(t, car, out)
	require.Eventually(t, func() bool { return strings.Contains(c.run("relay", "status"), "sending") }, 30*time.Second, 200*time.Millisecond)
	time.Sleep(10 * time.Millisecond)
	produce(t, r.kafka, 1)
	r.arrives(car[1], 1)
	// The relay writes down what it sent every 5 s.
	require.Eventually(t, func() bool { return strings.Contains(c.run("relay", "status"), "last sent") }, 30*time.Second, 200*time.Millisecond)

	fleet = strconv.Itoa(token)
	connect[5] = fleet
	assert.Contains(t, c.run(append(connect, "-yes")...), car[1], "the same DID again")
	c.run("relay", "disconnect", "-token-ids", fleet)
	assert.Contains(t, c.run("relay", "status"), "No vehicles")
	assert.NotContains(t, c.run("resolve", car[1]), address)
	produce(t, r.kafka, 2)
	time.Sleep(3 * time.Second)
	assert.Equal(t, []float64{1}, r.speeds(car[1]))
	c.run("relay", "disconnect", "-token-ids", fleet) // nothing is left to do
	c.run(append(connect, "-yes")...)
	assert.Contains(t, c.run("relay", "status"), hostname)
	r.dimocliShares(t, c, car[1])

	r.dimocliAfterRevokeSince(t, c, car[1], append(connect, "-yes"))

	// Deleted: the node erases what it has by itself, and the vehicle can start again.
	require.Equal(t, []float64{1, 3}, r.speeds(car[1]))
	out, err = c.try("delete", "-vehicles", car[1], "-yes")
	require.Error(t, err)
	assert.Contains(t, out, "-keep-history")
	out, err = c.try("delete", "-vehicles", car[1], "-erase") // and nobody answers the question
	require.Error(t, err)
	assert.Contains(t, out, "nothing was changed")
	assert.Contains(t, c.run("delete", "-vehicles", car[1], "-erase", "-yes"), car[1]+" deleted, and its data is being erased")
	require.Eventually(t, func() bool { return len(r.speeds(car[1])) == 0 }, 60*time.Second, 200*time.Millisecond)
	assert.Contains(t, c.run("delete", "-vehicles", car[1], "-erase", "-yes"), "deleted already")
	require.Eventually(t, func() bool { return !strings.Contains(c.run("relay", "status"), "sending") }, 30*time.Second, 200*time.Millisecond)
	out = c.run(append(connect, "-yes")...)
	assert.Contains(t, out, "connected to "+hostname)
	assert.NotContains(t, out, car[1])
}

// dimocliShares grants somebody a permission over car and takes it back, as the
// real org host judges it.
func (r *rig) dimocliShares(t *testing.T, c *cli, car string) {
	t.Helper()
	app := r.identity(t)
	uri := regexp.MustCompile(`at://(did:dimo:[a-z2-7]{24})/network\.dimo\.delegation/(\S+)`)
	m := uri.FindStringSubmatch(c.run("grant", "-vehicles", car, "-to", app.DID, "-abilities", "telemetry:read,telemetry:write", "-yes"))
	require.NotNil(t, m)
	proof := func() int {
		status, _, _ := r.send(t, app, http.DefaultClient, r.dauth, "read", http.MethodGet, r.orgHost, "/orgs/"+m[1]+"/delegations/"+m[2]+"/proof?vehicle="+car, nil)
		return status
	}
	require.Equal(t, http.StatusOK, proof())
	assert.Contains(t, c.run("grant", "-vehicles", car, "-to", app.DID, "-abilities", "telemetry:write,telemetry:read", "-yes"), "granted already")
	assert.Contains(t, c.run("grant", "-vehicles", car, "-to", app.DID, "-abilities", "telemetry:read", "-yes"), "in place of telemetry:read, telemetry:write")
	require.Equal(t, http.StatusOK, proof())
	assert.Contains(t, c.run("revoke", "-vehicles", car, "-to", app.DID, "-yes"), "revoked: telemetry:read")
	assert.NotEqual(t, http.StatusOK, proof())
	assert.Contains(t, c.run("revoke", "-vehicles", car, "-to", app.DID, "-yes"), "nothing to revoke")
	out, err := c.try("grant", "-vehicles", car, "-to", "did:dimo:"+strings.Repeat("a", 24), "-abilities", "telemetry:read", "-yes")
	require.Error(t, err)
	assert.Contains(t, out, "is not in the directory")
}

// dimocliAfterRevokeSince takes back what was granted since an hour ago, as when a key
// was stolen, and then connects and shares car again. connect is the command for that.
func (r *rig) dimocliAfterRevokeSince(t *testing.T, c *cli, car string, connect []string) {
	t.Helper()
	app := r.identity(t)
	lists := must(filepath.Glob(filepath.Join(c.home, ".dimo", "keys", "*.vehicles.json")))
	require.Len(t, lists, 1)
	share := []string{"grant", "-vehicles", lists[0], "-to", app.DID, "-abilities", "telemetry:read", "-yes"}
	uri := regexp.MustCompile(`at://(did:dimo:[a-z2-7]{24})/network\.dimo\.delegation/(\S+-` + strings.TrimPrefix(car, "did:dimo:") + `)`)
	m := uri.FindStringSubmatch(c.run(share...)) // the list also has the vehicle that isn't connected
	require.NotNil(t, m)
	proof := func() int {
		status, _, _ := r.send(t, app, http.DefaultClient, r.dauth, "read", http.MethodGet, r.orgHost, "/orgs/"+m[1]+"/delegations/"+m[2]+"/proof?vehicle="+car, nil)
		return status
	}
	require.Equal(t, http.StatusOK, proof())
	time.Sleep(time.Second) // what is revoked ends at a whole second, and the grant is to be in it
	c.run("revoke-since", "--did", car, "--since", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	// The org host reads the directory again within half a minute.
	require.Eventually(t, func() bool { return proof() != http.StatusOK }, 45*time.Second, time.Second)
	again := func(args []string) {
		out := ""
		require.Eventually(t, func() bool {
			var err error
			out, err = c.try(args...)
			return err == nil
		}, 45*time.Second, time.Second, "%s", &out)
	}
	again(share)
	require.Equal(t, http.StatusOK, proof())
	assert.Contains(t, c.run(share...), "granted already")
	again(connect)
	require.Eventually(t, func() bool { return strings.Contains(c.run("relay", "status"), "sending") }, 30*time.Second, 200*time.Millisecond)
	time.Sleep(time.Second)
	produce(t, r.kafka, 3)
	r.arrives(car, 1, 3)
}

// The real org host and dauth, and somebody who may not do this.
func TestWhoMayNot(t *testing.T) {
	r := newRig(t)
	owner := &cli{t: t, d: r.dimo, home: t.TempDir()}
	person := owner.create("--org-host", r.orgHost)
	car := owner.create("--controller", person)
	opening := must(os.ReadFile(filepath.Join(owner.home, ".dimo", "keys", strings.TrimPrefix(car, "did:dimo:")+".control.json")))
	status, body := owner.call(person, r.orgHost, "write", http.MethodPut, "/orgs/"+person+"/network.dimo.org.vehicleControl/"+car, json.RawMessage(opening), nil)
	require.Equal(t, http.StatusCreated, status, body)
	path := fmt.Sprintf("/v1/vehicles/%d", token)
	put := map[string]string{"nodeId": "acme", "code": "code", "vehicleDid": car}
	session := map[string]string{"X-Dimo-Session": r.dex.session("node-relay", wallet, person)}
	grant := func(c *cli, from, to, ability string) {
		status, body := c.call(from, r.orgHost, "write", http.MethodPut, "/orgs/"+from+"/network.dimo.delegation/g-"+strings.ReplaceAll(ability, ":", "-")+to[len(to)-4:], grantOf(t, from, to, car, ability), nil)
		require.Equal(t, http.StatusCreated, status, body)
	}
	refused := func(c *cli, who, scope string, want int, code string) {
		t.Helper()
		session := map[string]string{"X-Dimo-Session": r.dex.session("node-relay", wallet, who)}
		status, body := c.call(who, r.api, scope, http.MethodPut, path, put, session)
		assert.Equal(t, want, status, body)
		assert.Contains(t, body, code)
	}

	// A stranger writes the relay a grant over a car that isn't theirs.
	other := &cli{t: t, d: r.dimo, home: t.TempDir()}
	stranger := other.create("--org-host", r.orgHost)
	grant(other, stranger, r.relay.DID, "telemetry:write")
	refused(other, stranger, "write", http.StatusConflict, "no-grant")
	// And with the session the owner got for their own DID.
	status, body = other.call(stranger, r.api, "write", http.MethodPut, path, put, session)
	assert.Equal(t, http.StatusUnauthorized, status, body)
	assert.Contains(t, body, "sign-in-again")

	// Somebody the controller lets read the car, with the owner's session.
	grant(owner, person, stranger, "telemetry:read")
	refused(other, stranger, "write", http.StatusConflict, "no-grant")

	// The relay itself may only read, and the controller's token may only read.
	grant(owner, person, r.relay.DID, "telemetry:read")
	refused(owner, person, "write", http.StatusConflict, "no-grant")
	grant(owner, person, r.relay.DID, "telemetry:write")
	refused(owner, person, "read", http.StatusUnauthorized, "scope")
	status, body = owner.call(person, r.api, "write", http.MethodPut, path, put, session)
	require.Equal(t, http.StatusOK, status, body)

	// The car is transferred. The seller can't connect it again, whatever grants
	// they wrote before.
	buyer := &cli{t: t, d: r.dimo, home: t.TempDir()}
	next := buyer.create("--org-host", r.orgHost)
	owner.run("transfer", "--did", car, "--to", next)
	time.Sleep(200 * time.Millisecond) // the org host's control cache
	refused(owner, person, "write", http.StatusConflict, "no-grant")
}

// The program itself, as the image runs it.
func TestBinary(t *testing.T) {
	db := postgresDB(t)
	w, d := worldtest.New(t), newDex(t)
	w.SetNodes(worldtest.Node{ID: "acme", Hostname: hostname, ConnectCode: "code"})
	cluster := must(kfake.NewCluster(kfake.NumBrokers(1), kfake.SeedTopics(1, signals, events)))
	t.Cleanup(cluster.Close)
	api, ops := port(t), port(t)
	env := func(did string) []string {
		return []string{
			"PORT=" + api, "OPS_PORT=" + ops, "BASE_URL=http://127.0.0.1:" + api, "RELAY_DID=" + did,
			"SIGNING_KEY=" + keyPEM(must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))),
			"DATABASE_URL=" + db, "KAFKA_BROKERS=" + strings.Join(cluster.ListenAddrs(), ","), "NODE_CONTROL_INTERNAL_URL=" + w.NodeControl.URL,
			"IDENTITY_API_URL=" + w.Identity.URL, "DIRECTORY_URL=" + w.Directory.URL, "ORG_HOST_URL=" + w.OrgHost.URL, "DAUTH_URL=" + d.URL,
			"DAUTH_JWKS_URL=" + d.URL, "SESSION_ISSUER=" + d.URL, "SESSION_JWKS_URL=" + d.URL, "CHAIN_ID=137", "VEHICLE_NFT_ADDRESS=" + contract,
		}
	}

	cmd, out := start(t, "node-relay", nil, env("did:dimo:placeholder")...)
	require.Error(t, cmd.Wait())
	assert.Contains(t, out.String(), "RELAY_DID")
	assert.NotContains(t, out.String(), "PRIVATE KEY")

	cmd, out = start(t, "node-relay", nil, env(worldtest.DID("relay"))...)
	base := "http://127.0.0.1:" + ops
	waitFor(t, http.DefaultClient, base+"/ready")
	waitFor(t, http.DefaultClient, base+"/live")
	get := func(u string, code ...string) (int, string) {
		req := must(http.NewRequest(http.MethodGet, u, nil))
		for _, c := range code {
			req.Header.Set("X-Dimo-Connect-Code", c)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		return resp.StatusCode, string(must(io.ReadAll(resp.Body)))
	}
	require.Eventually(t, func() bool {
		_, m := get(base + "/metrics")
		return strings.Contains(m, `node_relay_check_age_seconds{check="owner"}`) && strings.Contains(m, "node_relay_node_list_age_seconds") && strings.Contains(m, `node_relay_links{state="sending"} 0`)
	}, 30*time.Second, 100*time.Millisecond)
	status, body := get("http://127.0.0.1:"+api+"/v1/nodes/acme", "code")
	assert.Equal(t, http.StatusOK, status, body)
	assert.Contains(t, body, address)
	status, _ = get("http://127.0.0.1:"+api+"/v1/nodes/acme", "nope")
	assert.Equal(t, http.StatusNotFound, status)
	status, _ = get("http://127.0.0.1:" + api + "/metrics")
	assert.Equal(t, http.StatusNotFound, status, "metrics are not public")

	require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
	require.NoError(t, cmd.Wait(), out.String())
	assert.NotContains(t, out.String(), `"level":"ERROR"`)
}
