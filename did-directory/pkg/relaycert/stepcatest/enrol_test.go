// Package stepcatest runs relaycert against the real thing: step-ca as a
// library, with dimo-node's external CA config, and this repository's dauth and
// did-directory as processes. It is a module of its own so that step-ca's
// dependencies never enter node-services.
package stepcatest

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
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/client"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/DIMO-Network/node-services/did-directory/pkg/operation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/relaycert"
	"github.com/DIMO-Network/node-services/did-directory/pkg/signin"
	"github.com/smallstep/certificates/authority/config"
	"github.com/smallstep/certificates/ca"
	"github.com/smallstep/cli-utils/step"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.step.sm/crypto/jose"
	"go.step.sm/crypto/minica"
)

const (
	caeHost = "cae.node.example"
	repo    = "../../../.."
)

// bin holds dauth and did-directory, built once from this repository.
var bin string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "stepcatest")
		if err != nil {
			log.Fatal(err)
		}
		defer func() { _ = os.RemoveAll(dir) }()
		bin = dir
		// With GOWORK off, as the images are built: from the root module's own
		// go.mod, not from this one's newer versions.
		build := exec.Command("go", "build", "-C", repo, "-o", dir, "./dauth/cmd/dauth", "./did-directory/cmd/did-directory")
		build.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
		if out, err := build.CombinedOutput(); err != nil {
			log.Printf("build: %v\n%s", err, out)
			return 1
		}

		// The relay template is a file under STEPPATH, as in the pod.
		tpl, err := os.ReadFile("testdata/x509_relay.tpl")
		if err != nil {
			log.Print(err)
			return 1
		}
		if err := os.Mkdir(filepath.Join(dir, "config"), 0o700); err != nil {
			log.Print(err)
			return 1
		}
		if err := os.WriteFile(filepath.Join(dir, "config", "x509_relay.tpl"), tpl, 0o600); err != nil {
			log.Print(err)
			return 1
		}
		_ = os.Setenv(step.PathEnv, dir)
		if err := step.Init(); err != nil {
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

// startCAE runs step-ca with dimo-node's own external CA config (testdata/
// external.ca.json is applications/ca/external.ca.json) and relayProv beside
// the admin key. hc trusts it and reaches it at its real name.
func startCAE(t *testing.T, relayProv map[string]any) (hc *http.Client, root *x509.Certificate) {
	t.Helper()
	mc := must(minica.New(minica.WithName("CAE")))
	d := t.TempDir()
	w := func(n string, b []byte) string {
		p := filepath.Join(d, n)
		require.NoError(t, os.WriteFile(p, b, 0o600))
		return p
	}
	crt := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	p := port(t)
	var m map[string]any
	require.NoError(t, json.Unmarshal(must(os.ReadFile("testdata/external.ca.json")), &m))
	m["address"] = "127.0.0.1:" + p
	m["root"] = w("root.crt", crt(mc.Root))
	m["crt"] = w("int.crt", crt(mc.Intermediate))
	m["key"] = w("int.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(mc.Signer))}))
	m["dnsNames"] = []any{caeHost}
	m["db"].(map[string]any)["dataSource"] = filepath.Join(d, "db")
	admin := must(jose.GenerateJWK("EC", "P-256", "ES256", "sig", "", 0))
	m["authority"].(map[string]any)["provisioners"] = []any{
		map[string]any{"type": "JWK", "name": "admin", "key": admin.Public()}, relayProv,
	}
	var cfg config.Config
	require.NoError(t, json.Unmarshal(must(json.Marshal(m)), &cfg))
	srv, err := ca.New(&cfg)
	require.NoError(t, err)
	go func() { _ = srv.Run() }()
	t.Cleanup(func() { _ = srv.Stop() })

	pool := x509.NewCertPool()
	pool.AddCert(mc.Root)
	var dialer net.Dialer
	hc = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == caeHost+":443" {
				addr = "127.0.0.1:" + p
			}
			return dialer.DialContext(ctx, network, addr)
		},
	}}
	waitFor(t, hc, "https://"+caeHost+"/health")
	return hc, mc.Root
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
	}, 20*time.Second, 50*time.Millisecond, u)
}

// start runs one of this repository's services until the test ends.
func start(t *testing.T, name string, env ...string) {
	t.Helper()
	cmd := exec.Command(filepath.Join(bin, name))
	cmd.Dir = t.TempDir() // no settings file or .env
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("%s:\n%s", name, out.String())
		}
	})
}

// relay is a DID of its own in the directory.
type relay struct {
	relaycert.Identity
	genesis *operation.Operation
}

type node struct {
	relaycert.Node
	// hc is the relay's client: the CAE at its real name, everything else as is.
	hc     *http.Client
	dir    *client.Client
	listed relay
}

// newNode is one node: a directory, dauth accepting one listed relay, and the
// CAE with dauth's key as its second provisioner.
func newNode(t *testing.T) *node {
	t.Helper()
	dirPort, dirOps := port(t), port(t)
	start(t, "did-directory", "ALLOW_MEMORY_STORE=true", "PORT="+dirPort, "MONITORING_PORT="+dirOps)
	n := &node{dir: client.New("http://127.0.0.1:" + dirPort)}
	require.Eventually(t, func() bool { return n.dir.Health(t.Context()) == nil }, 20*time.Second, 50*time.Millisecond)
	n.listed = n.newRelay(t)

	key := must(rsa.GenerateKey(rand.Reader, 2048))
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: must(x509.MarshalPKCS8PrivateKey(key))})
	dauthPort := port(t)
	base := "http://127.0.0.1:" + dauthPort
	start(t, "dauth",
		"PUBLIC_BASE_URL="+base, "SIGNIN_ISSUER="+base+"/signin", "DIRECTORY_URL="+n.dir.BaseURL(),
		"HTTP_ADDRESS=127.0.0.1:"+dauthPort, "OPS_ADDRESS=127.0.0.1:"+port(t),
		"JWT_AUDIENCE=dimo", "SIGNIN_ALLOWED_AUDIENCES=https://elsewhere.example", "SIGNIN_SIGNING_KEY_1="+string(keyPEM),
		"SIGNIN_RELAY_AUDIENCE=https://"+caeHost+relaycert.SignPath, "SIGNIN_RELAY_DIDS="+n.listed.DID,
		"SIGNIN_RATE_LIMIT_PER_SECOND=0",
	)

	hc, root := startCAE(t, relayProvisioner(base+"/signin", &key.PublicKey))
	waitFor(t, hc, base+"/signin/keys")
	n.hc = hc
	pool := x509.NewCertPool()
	pool.AddCert(root)
	n.Node = relaycert.Node{Dauth: base, CAE: "https://" + caeHost, CAERoots: pool}
	return n
}

// relayProvisioner is the CAE's second provisioner as dimo-node's nodectl
// renders it: dauth's sign-in key under dauth's issuer name.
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

func (n *node) newRelay(t *testing.T) relay {
	t.Helper()
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	pub := must(didkey.FromECDSA(&key.PublicKey)).DIDKey()
	op, err := operation.Sign(key, &operation.Unsigned{
		Type: operation.TypeCreate, RotationKeys: []string{pub}, VerificationMethods: map[string]string{"signing": pub},
		AlsoKnownAs: []string{}, Services: map[string]operation.Service{},
	})
	require.NoError(t, err)
	r := relay{Identity: relaycert.Identity{DID: must(operation.DID(op)), Key: key}, genesis: op}
	_, err = n.dir.Submit(t.Context(), r.DID, op)
	require.NoError(t, err)
	return r
}

func (n *node) deactivate(t *testing.T, r relay) {
	t.Helper()
	prev := must(operation.CID(r.genesis))
	op, err := operation.Sign(r.Key, &operation.Unsigned{
		Type: operation.TypeTombstone, RotationKeys: []string{}, VerificationMethods: map[string]string{},
		AlsoKnownAs: []string{}, Services: map[string]operation.Service{}, Prev: &prev,
	})
	require.NoError(t, err)
	_, err = n.dir.Submit(t.Context(), r.DID, op)
	require.NoError(t, err)
}

// token signs r in for one audience, as Enrol does.
func (n *node) token(t *testing.T, r relay, audience string) string {
	t.Helper()
	tok, err := signin.SignIn(t.Context(), signin.Request{Dauth: n.Dauth, DID: r.DID, Key: r.Key, Audience: []string{audience}, Scope: "read"})
	require.NoError(t, err)
	return tok.Token
}

func csr(t *testing.T, uri string, dns ...string) string {
	t.Helper()
	return csrNamed(t, uri, uri, dns...)
}

func csrNamed(t *testing.T, cn, uri string, dns ...string) string {
	t.Helper()
	u, err := url.Parse(uri)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn}, URIs: []*url.URL{u}, DNSNames: dns,
	}, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader)))
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// post sends body to the CAE and returns its status and answer.
func post(t *testing.T, hc *http.Client, path string, body any) (int, string) {
	t.Helper()
	resp, err := hc.Post("https://"+caeHost+path, "application/json", bytes.NewReader(must(json.Marshal(body))))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, string(must(io.ReadAll(resp.Body)))
}

func TestEnrol(t *testing.T) {
	n := newNode(t)
	cert, err := relaycert.Enrol(t.Context(), n.hc, n.listed.Identity, n.Node)
	require.NoError(t, err)

	leaf := cert.Leaf
	require.Len(t, leaf.URIs, 1)
	assert.Equal(t, n.listed.DID, leaf.URIs[0].String())
	assert.Empty(t, leaf.DNSNames)
	assert.Empty(t, leaf.IPAddresses)
	assert.Empty(t, leaf.EmailAddresses)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, leaf.ExtKeyUsage)
	assert.Empty(t, leaf.UnknownExtKeyUsage)
	assert.False(t, leaf.IsCA)
	// step-ca backdates by a minute.
	assert.InDelta(t, 168, leaf.NotAfter.Sub(leaf.NotBefore).Hours(), 0.05)

	inter := x509.NewCertPool()
	for _, der := range cert.Certificate[1:] {
		inter.AddCert(must(x509.ParseCertificate(der)))
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: n.CAERoots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	assert.NoError(t, err, "chains to the CAE, whose root din trusts")

	again, err := relaycert.Enrol(t.Context(), n.hc, n.listed.Identity, n.Node)
	require.NoError(t, err, "renewal is the same call")
	assert.NotEqual(t, leaf.SerialNumber, again.Leaf.SerialNumber)
	assert.False(t, leaf.PublicKey.(*ecdsa.PublicKey).Equal(again.Leaf.PublicKey), "with a new key")
}

func TestEnrol_Refusals(t *testing.T) {
	n := newNode(t)
	did := n.listed.DID
	signURL := "https://" + caeHost + relaycert.SignPath
	refused := func(t *testing.T, status int, body string) {
		t.Helper()
		assert.Contains(t, []int{http.StatusUnauthorized, http.StatusForbidden}, status, body)
		assert.NotContains(t, body, "BEGIN CERTIFICATE")
	}

	t.Run("unlisted DID", func(t *testing.T) {
		_, err := relaycert.Enrol(t.Context(), n.hc, n.newRelay(t).Identity, n.Node)
		assert.ErrorIs(t, err, relaycert.ErrNotAccepted)
	})
	t.Run("wrong key", func(t *testing.T) {
		_, err := relaycert.Enrol(t.Context(), n.hc, relaycert.Identity{DID: did, Key: n.newRelay(t).Key}, n.Node)
		assert.ErrorContains(t, err, "sign in: token: 401")
		assert.NotErrorIs(t, err, relaycert.ErrNotAccepted)
	})
	t.Run("token reused", func(t *testing.T) {
		tok := n.token(t, n.listed, signURL)
		status, body := post(t, n.hc, relaycert.SignPath, map[string]any{"csr": csr(t, did), "ott": tok})
		require.Equal(t, http.StatusCreated, status, body)
		status, body = post(t, n.hc, relaycert.SignPath, map[string]any{"csr": csr(t, did), "ott": tok})
		refused(t, status, body)
	})
	t.Run("CSR for another DID", func(t *testing.T) {
		status, body := post(t, n.hc, relaycert.SignPath, map[string]any{"csr": csr(t, "did:dimo:somebodyelse"), "ott": n.token(t, n.listed, signURL)})
		refused(t, status, body)
	})
	t.Run("CSR whose URI alone is another DID", func(t *testing.T) {
		status, body := post(t, n.hc, relaycert.SignPath, map[string]any{"csr": csrNamed(t, did, "did:dimo:somebodyelse"), "ott": n.token(t, n.listed, signURL)})
		refused(t, status, body)
	})
	t.Run("CSR with a DNS name", func(t *testing.T) {
		status, body := post(t, n.hc, relaycert.SignPath, map[string]any{"csr": csr(t, did, "din.node.example"), "ott": n.token(t, n.listed, signURL)})
		refused(t, status, body)
	})
	t.Run("a month", func(t *testing.T) {
		status, body := post(t, n.hc, relaycert.SignPath, map[string]any{"csr": csr(t, did), "ott": n.token(t, n.listed, signURL), "notAfter": "744h"})
		refused(t, status, body)
	})
	t.Run("token for another audience", func(t *testing.T) {
		status, body := post(t, n.hc, relaycert.SignPath, map[string]any{"csr": csr(t, did), "ott": n.token(t, n.listed, "https://elsewhere.example")})
		refused(t, status, body)
	})
	t.Run("revoke", func(t *testing.T) {
		cert, err := relaycert.Enrol(t.Context(), n.hc, n.listed.Identity, n.Node)
		require.NoError(t, err)
		status, body := post(t, n.hc, "/1.0/revoke", map[string]any{
			"serial": cert.Leaf.SerialNumber.String(), "ott": n.token(t, n.listed, signURL), "reasonCode": 1, "passive": true,
		})
		refused(t, status, body)
	})
	t.Run("step-ca's own renewal", func(t *testing.T) {
		cert, err := relaycert.Enrol(t.Context(), n.hc, n.listed.Identity, n.Node)
		require.NoError(t, err)
		tr := n.hc.Transport.(*http.Transport).Clone()
		tr.TLSClientConfig.Certificates = []tls.Certificate{*cert}
		defer tr.CloseIdleConnections()
		status, body := post(t, &http.Client{Transport: tr}, "/1.0/renew", nil)
		refused(t, status, body)
	})
	// Last: it ends the listed relay.
	t.Run("deactivated DID", func(t *testing.T) {
		n.deactivate(t, n.listed)
		_, err := relaycert.Enrol(t.Context(), n.hc, n.listed.Identity, n.Node)
		require.Error(t, err)
		assert.ErrorContains(t, err, "sign in: ")
		assert.NotErrorIs(t, err, relaycert.ErrNotAccepted)
	})
}
