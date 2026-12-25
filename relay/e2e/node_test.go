// Package e2e runs the relay against the real services on one machine: DIMO's
// did-directory, dauth and org host, and a node's dauth, external CA (step-ca as
// a library) and din with its lake, all built from this repository. Kafka is
// kfake; identity-api, dex and node-control are stand-ins. It is a module of its
// own so that step-ca's dependencies never enter node-services.
package e2e

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/relaycert"
	"github.com/smallstep/certificates/authority/config"
	"github.com/smallstep/certificates/ca"
	"github.com/smallstep/cli-utils/step"
	"github.com/stretchr/testify/require"
	"go.step.sm/crypto/jose"
	"go.step.sm/crypto/minica"
)

const (
	repo     = "../.."
	hostname = "nodes.acme.example"
	// caTestdata is dimo-node's external CA config and certificate template.
	caTestdata = repo + "/did-directory/pkg/relaycert/stepcatest/testdata"
)

// bin holds this repository's binaries, built once, and extensions what DuckDB loads.
var bin, extensions string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "relay-e2e")
		if err != nil {
			log.Fatal(err)
		}
		defer func() { _ = os.RemoveAll(dir) }()
		bin = dir
		if ready := os.Getenv("RELAY_E2E_BIN"); ready != "" { // built before, while working on the tests
			bin = ready
		}
		build := exec.Command("go", "build", "-C", repo, "-o", dir, "./dauth/cmd/dauth", "./did-directory/cmd/did-directory", "./did-directory/cmd/org-host",
			"./did-directory/cmd/dimocli", "./din/cmd/din", "./dq/cmd/dq", "./vt/cmd/vt", "./relay/cmd/node-relay")
		build.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=1")
		named, err := orgHostThatDials(dir)
		if err != nil {
			log.Print(err)
			return 1
		}
		if bin != dir {
			build, named = exec.Command("true"), exec.Command("true")
		}
		if out, err := named.CombinedOutput(); err != nil {
			log.Printf("build: %v\n%s", err, out)
			return 1
		}
		if out, err := build.CombinedOutput(); err != nil {
			log.Printf("build: %v\n%s", err, out)
			return 1
		}
		// Before the tests, as an image's build does it: the programs run behind a
		// proxy that is their internet, and has no DuckDB to download from.
		extensions = filepath.Join(dir, "extensions")
		for _, args := range [][]string{{filepath.Join(bin, "din"), "install-duckdb-extensions", extensions},
			{"go", "run", "-C", repo, "./dq/internal/service/duck/installext", "-dir", extensions}} {
			install := exec.Command(args[0], args[1:]...)
			install.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=1")
			if out, err := install.CombinedOutput(); err != nil {
				log.Printf("%v: %v\n%s", args, err, out)
				return 1
			}
		}
		// The relay template is a file under STEPPATH, as in the pod.
		tpl, err := os.ReadFile(filepath.Join(caTestdata, "x509_relay.tpl"))
		if err == nil {
			err = os.Mkdir(filepath.Join(dir, "config"), 0o700)
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, "config", "x509_relay.tpl"), tpl, 0o600)
		}
		if err == nil {
			err = os.Setenv(step.PathEnv, dir)
		}
		if err == nil {
			err = step.Init()
		}
		if err != nil {
			log.Print(err)
			return 1
		}
		return m.Run()
	}())
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func port(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	_, p, err := net.SplitHostPort(l.Addr().String())
	require.NoError(t, err)
	return p
}

func pemOf(kind string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
}

func keyPEM(key any) string {
	return string(pemOf("PRIVATE KEY", must(x509.MarshalPKCS8PrivateKey(key))))
}

func file(t *testing.T, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(p, b, 0o600))
	return p
}

type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (o *output) Write(p []byte) (int, error) { o.mu.Lock(); defer o.mu.Unlock(); return o.b.Write(p) }
func (o *output) String() string              { o.mu.Lock(); defer o.mu.Unlock(); return o.b.String() }

// start runs one of the binaries until the test ends.
func start(t *testing.T, name string, args []string, env ...string) (*exec.Cmd, *output) {
	t.Helper()
	var cmd *exec.Cmd
	if p, ok := pods[name]; ok && images != "" {
		cmd = podCommand(t, name, p, args, env)
	} else {
		cmd = exec.Command(filepath.Join(bin, name), args...)
		cmd.Dir = t.TempDir() // no settings file or .env
		cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "DUCKDB_EXTENSION_DIR=" + extensions}, env...)
	}
	out := &output{}
	cmd.Stdout, cmd.Stderr = out, out
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		if t.Failed() {
			t.Logf("%s:\n%s", name, out.String())
		}
	})
	return cmd, out
}

func waitFor(t *testing.T, hc *http.Client, u string) {
	t.Helper()
	require.Eventually(t, func() bool {
		r, err := hc.Get(u)
		if err != nil {
			return false
		}
		_ = r.Body.Close()
		return r.StatusCode == http.StatusOK
	}, 60*time.Second, 50*time.Millisecond, u)
}

// identity is a DID of its own with a #signing key.
type identity struct {
	DID string
	Key *ecdsa.PrivateKey
}

// dimo is DIMO's side: the directory, dauth and the org host.
type dimo struct {
	directory, dauth, orgHost string
	client                    *client.Client
}

func startDirectory(t *testing.T) *dimo {
	t.Helper()
	p := port(t)
	start(t, "did-directory", nil, "ALLOW_MEMORY_STORE=true", "PORT="+p, "MONITORING_PORT="+port(t))
	d := &dimo{directory: "http://127.0.0.1:" + p}
	d.client = client.New(d.directory)
	require.Eventually(t, func() bool { return d.client.Health(t.Context()) == nil }, 30*time.Second, 50*time.Millisecond)
	return d
}

func (d *dimo) identity(t *testing.T, aliases ...string) identity {
	t.Helper()
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	pub := must(didkey.FromECDSA(&key.PublicKey)).DIDKey()
	op, err := operation.Sign(key, &operation.Unsigned{
		Type: operation.TypeCreate, RotationKeys: []string{pub}, VerificationMethods: map[string]string{"signing": pub},
		AlsoKnownAs: append([]string{}, aliases...), Services: map[string]operation.Service{},
	})
	require.NoError(t, err)
	did := must(operation.DID(op))
	_, err = d.client.Submit(t.Context(), did, op)
	require.NoError(t, err)
	return identity{did, key}
}

// startDauth runs a dauth known as base and returns its sign-in key.
func (d *dimo) startDauth(t *testing.T, port, base string, env ...string) *rsa.PublicKey {
	t.Helper()
	key := must(rsa.GenerateKey(rand.Reader, 2048))
	start(t, "dauth", nil, append([]string{
		"PUBLIC_BASE_URL=" + base, "SIGNIN_ISSUER=" + base + "/signin", "DIRECTORY_URL=" + d.directory,
		"HTTP_ADDRESS=127.0.0.1:" + port, "OPS_ADDRESS=127.0.0.1:0", "JWT_AUDIENCE=dimo",
		"SIGNIN_SIGNING_KEY_1=" + keyPEM(key), "SIGNIN_RATE_LIMIT_PER_SECOND=0",
	}, env...)...)
	waitFor(t, http.DefaultClient, "http://127.0.0.1:"+port+"/signin/keys")
	return &key.PublicKey
}

// start runs all of DIMO's side. relayURL is the relay's API. The node's din,
// whose DID is issuer, may ask the org host about grants: by the host's own
// settings, or, for a customer's node c, once it is registered.
func (d *dimo) start(t *testing.T, issuer, relayURL string, c *customer) {
	t.Helper()
	dauthPort, orgPort := port(t), port(t)
	d.dauth, d.orgHost = "http://127.0.0.1:"+dauthPort, "http://127.0.0.1:"+orgPort
	program, env := "org-host", []string(nil)
	if c != nil {
		c.front = newFront(t, d.orgHost)
		d.orgHost = c.front.URL
		program, env = "org-host-dials", []string{"SSL_CERT_FILE=" + c.roots, dialEnv + "=" + c.dauth}
	}
	d.startDauth(t, dauthPort, d.dauth, "SIGNIN_ALLOWED_AUDIENCES="+d.orgHost+","+relayURL)
	m := map[string]any{
		"PORT": must(net.LookupPort("tcp", orgPort)), "LOG_LEVEL": "info", "ORG_SIGNER": "local",
		"MASTER_KEY":        base64.StdEncoding.EncodeToString(make([]byte, 32)),
		"IDENTITY_JWKS_URL": d.dauth + "/signin/keys", "IDENTITY_ISSUER": d.dauth + "/signin", "IDENTITY_AUDIENCE": d.orgHost,
		"DIRECTORY_URL": d.directory, "ISSUER_DIDS": []string{issuer}, "CONTROL_CACHE_TTL": "100ms",
	}
	if c != nil {
		m["ISSUER_DIDS"], m["ISSUER_ADMIN_DIDS"] = []string{}, []string{c.admin.DID}
		m["NODE_RATE_LIMIT_RPS"], m["NODE_RATE_LIMIT_BURST"] = c.rps, c.burst
	}
	settings := file(t, "org-host.yaml", must(json.Marshal(m))) // JSON is YAML
	_, out := start(t, program, []string{"-settings", settings}, env...)
	if c != nil {
		c.log = out
	}
	waitFor(t, http.DefaultClient, d.orgHost+"/health")
}

// node is a customer's node, reached by its real names through client.
type node struct {
	din  identity
	addr map[string]string // name: where it listens
	pool *x509.CertPool    // what a browser would trust
	lake string            // the catalog's DSN
	data string            // the lake's files

	dinCmd *exec.Cmd
	dinLog *output
}

// relayProvisioner is the CAE's second provisioner as nodectl renders it:
// dauth's sign-in key under dauth's issuer name.
func relayProvisioner(issuer string, pub *rsa.PublicKey) map[string]any {
	b64 := base64.RawURLEncoding.EncodeToString
	n, e := b64(pub.N.Bytes()), b64(big.NewInt(int64(pub.E)).Bytes())
	h := crypto.SHA256.New()
	_, _ = fmt.Fprintf(h, `{"e":%q,"kty":"RSA","n":%q}`, e, n) // RFC 7638, dauth's kid
	return map[string]any{
		"type": "JWK", "name": issuer,
		"key": map[string]any{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": b64(h.Sum(nil)), "n": n, "e": e},
		"claims": map[string]any{
			"minTLSCertDuration": "5m", "defaultTLSCertDuration": "168h", "maxTLSCertDuration": "168h",
			"disableRenewal": true, "enableSSHCA": false,
		},
		"options": map[string]any{"x509": map[string]any{"templateFile": "config/x509_relay.tpl"}},
	}
}

// startNode runs a node that lists relay. Its own dauth speaks for it to the org
// host when it is a customer's, c, and DIMO's does otherwise.
func (d *dimo) startNode(t *testing.T, din identity, relay string, catalog string, c *customer) *node {
	t.Helper()
	n := &node{din: din, addr: map[string]string{}, pool: x509.NewCertPool(), lake: catalog, data: t.TempDir()}
	var web *minica.CA // the public CA that the bare web names use
	if c != nil {
		web, n.addr["dauth"] = c.web, c.dauth
	} else {
		web = must(minica.New(minica.WithName("web")))
	}
	n.pool.AddCert(web.Root)
	leaf := func(ca *minica.CA, name string) (crt, key []byte) {
		k := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		c := must(ca.Sign(&x509.Certificate{PublicKey: &k.PublicKey, DNSNames: []string{name + "." + hostname}, NotAfter: time.Now().Add(12 * time.Hour)}))
		return append(pemOf("CERTIFICATE", c.Raw), pemOf("CERTIFICATE", ca.Intermediate.Raw)...), []byte(keyPEM(k))
	}
	proxy := func(name string, h http.Handler) {
		crt, key := leaf(web, name)
		s := httptest.NewUnstartedServer(h)
		if at := n.addr[name]; at != "" {
			_ = s.Listener.Close()
			s.Listener = must(net.Listen("tcp", at))
		}
		s.TLS = &tls.Config{Certificates: []tls.Certificate{must(tls.X509KeyPair(crt, key))}}
		s.StartTLS()
		t.Cleanup(s.Close)
		n.addr[name] = s.Listener.Addr().String()
	}

	base, dauthPort := "https://dauth."+hostname, port(t)
	dauthEnv, dinEnv := []string{"SIGNIN_RELAY_AUDIENCE=https://cae." + hostname + relaycert.SignPath, "SIGNIN_RELAY_DIDS=" + relay},
		[]string{"SOURCES_DAUTH_URL=" + d.dauth, "SOURCES_GRANT_TTL=1s"}
	if c != nil {
		dauthEnv = append(dauthEnv, "SIGNIN_ALLOWED_AUDIENCES="+d.orgHost, "ORG_HOST_URL="+d.orgHost, "DAUTH_DID="+sharedDauthDID,
			"EXCHANGE_ISSUER="+base+"/exchange", "EXCHANGE_AUDIENCE=dq,din", "EXCHANGE_SIGNING_KEY_1="+keyPEM(must(rsa.GenerateKey(rand.Reader, 2048))))
		dinEnv = append(c.reach(t), "SOURCES_DAUTH_URL="+base, "SOURCES_GRANT_TTL="+c.grantTTL)
	}
	signKey := d.startDauth(t, dauthPort, base, dauthEnv...)
	proxy("dauth", httputil.NewSingleHostReverseProxy(must(url.Parse("http://127.0.0.1:"+dauthPort))))
	if c != nil {
		c.register(t, d, base, din.DID)
	}

	// The external CA, which signs relays' certificates.
	cae := must(minica.New(minica.WithName("CAE")))
	dir := t.TempDir()
	put := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o600))
		return p
	}
	caeRoot := pemOf("CERTIFICATE", cae.Root.Raw)
	var m map[string]any
	require.NoError(t, json.Unmarshal(must(os.ReadFile(filepath.Join(caTestdata, "external.ca.json"))), &m))
	n.addr["cae"] = "127.0.0.1:" + port(t)
	m["address"], m["dnsNames"] = n.addr["cae"], []any{"cae." + hostname}
	m["root"], m["crt"] = put("root.crt", caeRoot), put("int.crt", pemOf("CERTIFICATE", cae.Intermediate.Raw))
	m["key"] = put("int.key", []byte(keyPEM(cae.Signer)))
	m["db"].(map[string]any)["dataSource"] = filepath.Join(dir, "db")
	admin := must(jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0))
	m["authority"].(map[string]any)["provisioners"] = []any{map[string]any{"type": "JWK", "name": "admin", "key": admin.Public()}, relayProvisioner(base+"/signin", signKey)}
	var cfg config.Config
	require.NoError(t, json.Unmarshal(must(json.Marshal(m)), &cfg))
	srv, err := ca.New(&cfg)
	require.NoError(t, err)
	go func() { _ = srv.Run() }()
	t.Cleanup(func() { _ = srv.Stop() })

	// din, with a root of its own.
	internal := must(minica.New(minica.WithName("node")))
	crt, key := leaf(internal, "din")
	dinRoot := pemOf("CERTIFICATE", internal.Root.Raw)
	n.addr["din"] = "127.0.0.1:" + port(t)
	ops := port(t)
	dinEnv = append(dinEnv,
		"DIS_CONNECTION_ADDRESS="+n.addr["din"], "DIS_ATTESTATION_ADDRESS=127.0.0.1:"+port(t), "OPS_ADDRESS=127.0.0.1:"+ops,
		"TLS_CERT_FILE="+put("din.crt", crt), "TLS_KEY_FILE="+put("din.key", key), "TLS_CA_CERT_FILE="+put("clients.crt", caeRoot),
		"SOURCES_ORG_HOST_URL="+d.orgHost, "SOURCES_DIRECTORY_URL="+d.directory,
		"SOURCES_DID="+din.DID, "SOURCES_KEY_FILE="+put("signing.pem", []byte(keyPEM(din.Key))), "SOURCES_RELAY_DIDS="+relay,
		"SOURCES_KEY_TTL=1s",
		"NATS_MODE=embedded", "NATS_STORE_DIR="+t.TempDir(), "BLOB_BUCKET="+t.TempDir(),
		// din's defaults reserve 110 GB, more than a CI machine has free. These are a node's.
		"SIGNALS_MAX_BYTES=2147483648", "EVENTS_MAX_BYTES=1073741824",
		"DUCKLAKE_CATALOG_DSN="+n.lake, "DUCKLAKE_DATA_PATH="+n.data, "SINK_MAX_AGE=200ms", "SINK_MIN_FLUSH_BYTES=1",
		"LAKE_MAINTENANCE_ENABLED=true", "ERASE_DIRECTORY_URL="+d.directory, "ERASE_INTERVAL=1s",
	)
	if c != nil {
		dinEnv = append(dinEnv, c.dinEnv...)
	}
	n.dinCmd, n.dinLog = start(t, "din", nil, dinEnv...)

	proxy("storage-node", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/index.json" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"services": []map[string]string{
			{"name": "Din", "url": "https://din." + hostname, "rootCertificate": string(dinRoot)},
			{"name": "Auth", "url": base + "/signin"},
			{"name": "CAE", "url": "https://cae." + hostname, "rootCertificate": string(caeRoot)},
		}})
	}))
	waitFor(t, http.DefaultClient, "http://127.0.0.1:"+ops+"/ready")
	return n
}

// client reaches the node by its names, as production's reaches a real one.
func (n *node) client(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: n.pool}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			for name, at := range n.addr {
				if host == name+"."+hostname {
					return new(net.Dialer).DialContext(ctx, network, at)
				}
			}
			return nil, fmt.Errorf("the relay dialed %s", addr)
		}}}
}
