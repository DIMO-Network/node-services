package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeClock is an injected clock the tests advance by hand.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{t: time.Unix(1_800_000_000, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// lockedBuffer is a log sink that handshake goroutines can write to while the
// test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// issueServerNotAfter is a loopback server leaf that expires at notAfter, so
// tests can tell two certificates apart by their expiry.
func (ca *testCA) issueServerNotAfter(t *testing.T, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// reloadServer serves a connection server whose reloader runs on clock and
// logs to logs; every request that reaches the handler gets 200.
func reloadServer(t *testing.T, cfg ConnectionConfig, clock *fakeClock, logs *lockedBuffer) string {
	t.Helper()
	cfg.now = clock.Now
	cfg.Logger = zerolog.New(logs)
	return startConnectionServer(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
}

// handshakeResult is what a test needs from one request.
type handshakeResult struct {
	StatusCode int
	Proto      string
	// ServedNotAfter is the server leaf's expiry.
	ServedNotAfter time.Time
}

// handshake makes one request on a fresh connection (no reuse, no session
// resumption).
func handshake(t *testing.T, url string, roots *x509.CertPool, clientCert *tls.Certificate, mod func(*tls.Config)) (handshakeResult, error) {
	t.Helper()
	cfg := &tls.Config{RootCAs: roots, NextProtos: []string{"h2", "http/1.1"}}
	if clientCert != nil {
		cfg.Certificates = []tls.Certificate{*clientCert}
	}
	if mod != nil {
		mod(cfg)
	}
	tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := client.Get(url + "/")
	if err != nil {
		return handshakeResult{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	res := handshakeResult{StatusCode: resp.StatusCode, Proto: resp.Proto}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		res.ServedNotAfter = resp.TLS.PeerCertificates[0].NotAfter
	}
	return res, nil
}

func poolOf(cas ...*testCA) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, ca := range cas {
		pool.AddCert(ca.cert)
	}
	return pool
}

func servedNotAfter(t *testing.T, url string, ca *testCA, client *tls.Certificate) time.Time {
	t.Helper()
	res, err := handshake(t, url, poolOf(ca), client, nil)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.False(t, res.ServedNotAfter.IsZero(), "the server presented a certificate")
	return res.ServedNotAfter
}

func serverNotAfterGauge() float64 {
	return testutil.ToFloat64(tlsCertNotAfter.WithLabelValues("server"))
}

// TestCertReload_ServesNewCertificate: cert A is served; once the files hold
// cert B, B is served after the next check, and not before it.
// Not parallel: it reads the process-wide din_tls_cert_not_after_seconds.
func TestCertReload_ServesNewCertificate(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, "din test root CA")
	certA := ca.issueServerNotAfter(t, time.Now().Add(2*time.Hour).Truncate(time.Second))
	certB := ca.issueServerNotAfter(t, time.Now().Add(3*time.Hour).Truncate(time.Second))
	certFile, keyFile := writeCertFiles(t, dir, certA)
	caFile := writeCAFile(t, dir, "root_ca.crt", ca)
	client := ca.issueRelay(t)

	clock := newFakeClock()
	logs := &lockedBuffer{}
	url := reloadServer(t, ConnectionConfig{TLSCertFile: certFile, TLSKeyFile: keyFile, ClientCAFiles: []string{caFile}}, clock, logs)

	assert.Equal(t, certA.Leaf.NotAfter, servedNotAfter(t, url, ca, &client))
	assert.InDelta(t, float64(certA.Leaf.NotAfter.Unix()), serverNotAfterGauge(), 0)

	writeCertFiles(t, dir, certB)
	clock.Advance(certReloadInterval - time.Second)
	assert.Equal(t, certA.Leaf.NotAfter, servedNotAfter(t, url, ca, &client), "files are checked at most every 30s")

	clock.Advance(time.Second)
	assert.Equal(t, certB.Leaf.NotAfter, servedNotAfter(t, url, ca, &client))
	assert.InDelta(t, float64(certB.Leaf.NotAfter.Unix()), serverNotAfterGauge(), 0)
	assert.Contains(t, logs.String(), "reloaded")
}

// TestCertReload_SymlinkSwap is how a Kubernetes secret volume updates: the
// files are symlinks through ..data, which is swapped to a new directory.
func TestCertReload_SymlinkSwap(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, "din test root CA")
	certA := ca.issueServerNotAfter(t, time.Now().Add(2*time.Hour).Truncate(time.Second))
	certB := ca.issueServerNotAfter(t, time.Now().Add(3*time.Hour).Truncate(time.Second))

	verA := filepath.Join(dir, "..2026_12_19_a")
	verB := filepath.Join(dir, "..2026_12_19_b")
	require.NoError(t, os.Mkdir(verA, 0o700))
	require.NoError(t, os.Mkdir(verB, 0o700))
	writeCertFiles(t, verA, certA)
	writeCAFile(t, verA, "ca.crt", ca)
	writeCertFiles(t, verB, certB)
	writeCAFile(t, verB, "ca.crt", ca)

	data := filepath.Join(dir, "..data")
	require.NoError(t, os.Symlink(filepath.Base(verA), data))
	for _, name := range []string{"tls.crt", "tls.key", "ca.crt"} {
		require.NoError(t, os.Symlink(filepath.Join("..data", name), filepath.Join(dir, name)))
	}
	client := ca.issueRelay(t)

	clock := newFakeClock()
	logs := &lockedBuffer{}
	url := reloadServer(t, ConnectionConfig{
		TLSCertFile:   filepath.Join(dir, "tls.crt"),
		TLSKeyFile:    filepath.Join(dir, "tls.key"),
		ClientCAFiles: []string{filepath.Join(dir, "ca.crt")},
	}, clock, logs)
	assert.Equal(t, certA.Leaf.NotAfter, servedNotAfter(t, url, ca, &client))

	tmp := filepath.Join(dir, "..data_tmp")
	require.NoError(t, os.Symlink(filepath.Base(verB), tmp))
	require.NoError(t, os.Rename(tmp, data))
	clock.Advance(certReloadInterval)
	assert.Equal(t, certB.Leaf.NotAfter, servedNotAfter(t, url, ca, &client))
}

// TestCertReload_ClientCAAddsRoot: a client on a root the CA file does not
// hold is refused; once the file adds that root it is accepted. Every other
// setting of the TLS config survives the reload.
func TestCertReload_ClientCAAddsRoot(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	rootA := newTestCA(t, "root A")
	rootC := newTestCA(t, "root C")
	serverCert := rootA.issue(t, "localhost", true)
	certFile, keyFile := writeCertFiles(t, dir, serverCert)
	caFile := writeCAFile(t, dir, "ca.crt", rootA)
	clientA := rootA.issueRelay(t)
	clientC := rootC.issueRelay(t)
	roots := poolOf(rootA)

	clock := newFakeClock()
	logs := &lockedBuffer{}
	url := reloadServer(t, ConnectionConfig{TLSCertFile: certFile, TLSKeyFile: keyFile, ClientCAFiles: []string{caFile}}, clock, logs)

	resp, err := handshake(t, url, roots, &clientA, nil)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "HTTP/2.0", resp.Proto, "h2 is negotiated before a reload")
	_, err = handshake(t, url, roots, &clientC, nil)
	require.Error(t, err, "root C is not trusted yet")

	require.NoError(t, os.WriteFile(caFile, append(append([]byte{}, rootA.pem...), rootC.pem...), 0o600))
	clock.Advance(certReloadInterval)

	resp, err = handshake(t, url, roots, &clientC, nil)
	require.NoError(t, err, "root C is trusted after the reload")
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "HTTP/2.0", resp.Proto, "ALPN survives the reload")

	resp, err = handshake(t, url, roots, &clientA, nil)
	require.NoError(t, err, "root A is still trusted")
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	_, err = handshake(t, url, roots, nil, nil)
	require.Error(t, err, "a client certificate is still required")

	_, err = handshake(t, url, roots, &clientC, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS11 })
	require.Error(t, err, "MinVersion survives the reload")

	untrusted := newTestCA(t, "root X").issueRelay(t)
	_, err = handshake(t, url, roots, &untrusted, nil)
	require.Error(t, err, "a root in neither file is refused")
}

// TestCertReload_HalfWrittenKeepsLastGood: an unparseable certificate, a
// certificate whose key has not arrived yet, and an unparseable CA file all
// keep the last good material serving, log an error at a bounded rate, and
// leave the gauge alone. Not parallel: it reads the process-wide gauge.
func TestCertReload_HalfWrittenKeepsLastGood(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, "din test root CA")
	certA := ca.issueServerNotAfter(t, time.Now().Add(2*time.Hour).Truncate(time.Second))
	certB := ca.issueServerNotAfter(t, time.Now().Add(3*time.Hour).Truncate(time.Second))
	certFile, keyFile := writeCertFiles(t, dir, certA)
	caFile := writeCAFile(t, dir, "ca.crt", ca)
	client := ca.issueRelay(t)

	clock := newFakeClock()
	logs := &lockedBuffer{}
	url := reloadServer(t, ConnectionConfig{TLSCertFile: certFile, TLSKeyFile: keyFile, ClientCAFiles: []string{caFile}}, clock, logs)
	assert.Equal(t, certA.Leaf.NotAfter, servedNotAfter(t, url, ca, &client))

	// Half-written certificate file.
	good, err := os.ReadFile(certFile)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(certFile, good[:len(good)/2], 0o600))
	clock.Advance(certReloadInterval)
	assert.Equal(t, certA.Leaf.NotAfter, servedNotAfter(t, url, ca, &client), "the last good certificate keeps serving")
	assert.InDelta(t, float64(certA.Leaf.NotAfter.Unix()), serverNotAfterGauge(), 0, "the gauge keeps the served certificate")
	assert.Equal(t, 1, strings.Count(logs.String(), `"level":"error"`), "the failure is logged")

	// Still broken on the next checks: no new error line until the log
	// interval has passed.
	for range 3 {
		clock.Advance(certReloadInterval)
		assert.Equal(t, certA.Leaf.NotAfter, servedNotAfter(t, url, ca, &client))
	}
	assert.Equal(t, 1, strings.Count(logs.String(), `"level":"error"`), "the error log is rate-limited")

	// Certificate B written, its key not yet: the pair does not match.
	certPEM, err := os.ReadFile(writeCertFilesTo(t, t.TempDir(), certB))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	clock.Advance(certReloadInterval)
	assert.Equal(t, certA.Leaf.NotAfter, servedNotAfter(t, url, ca, &client), "a mismatched pair never replaces the last good one")
	assert.InDelta(t, float64(certA.Leaf.NotAfter.Unix()), serverNotAfterGauge(), 0)

	// The key arrives.
	writeCertFiles(t, dir, certB)
	clock.Advance(certReloadInterval)
	assert.Equal(t, certB.Leaf.NotAfter, servedNotAfter(t, url, ca, &client))
	assert.InDelta(t, float64(certB.Leaf.NotAfter.Unix()), serverNotAfterGauge(), 0)

	// Half-written CA file: clients on the old root are still accepted.
	require.NoError(t, os.WriteFile(caFile, ca.pem[:len(ca.pem)/2], 0o600))
	clock.Advance(errLogInterval)
	assert.Equal(t, certB.Leaf.NotAfter, servedNotAfter(t, url, ca, &client), "the last good CA pool keeps serving")
	assert.Equal(t, 2, strings.Count(logs.String(), `"level":"error"`), "the CA failure is logged once the log interval has passed")
}

// writeCertFilesTo writes cert into dir and returns the certificate file path.
func writeCertFilesTo(t *testing.T, dir string, cert tls.Certificate) string {
	t.Helper()
	certPath, _ := writeCertFiles(t, dir, cert)
	return certPath
}

// TestNewConnectionServer_StartupFailsOnBadFiles: the reloader tolerates a bad
// file only after a good start.
func TestNewConnectionServer_StartupFailsOnBadFiles(t *testing.T) {
	t.Parallel()
	_, cfg := connectionTestSetup(t)
	dir := t.TempDir()

	bad := filepath.Join(dir, "bad.pem")
	require.NoError(t, os.WriteFile(bad, []byte("-----BEGIN CERTIFICATE-----\nnot base64\n"), 0o600))

	t.Run("unparseable certificate", func(t *testing.T) {
		c := cfg
		c.TLSCertFile = bad
		_, err := NewConnectionServer(c, http.NotFoundHandler())
		require.Error(t, err)
	})
	t.Run("unparseable CA", func(t *testing.T) {
		c := cfg
		c.ClientCAFiles = []string{bad}
		_, err := NewConnectionServer(c, http.NotFoundHandler())
		require.Error(t, err)
	})
	t.Run("key does not match certificate", func(t *testing.T) {
		other := newTestCA(t, "other").issue(t, "localhost", true)
		_, otherKey := writeCertFiles(t, dir, other)
		c := cfg
		c.TLSKeyFile = otherKey
		_, err := NewConnectionServer(c, http.NotFoundHandler())
		require.Error(t, err)
	})
}

// TestNewConnectionServer_TLSConfigHooks: the server cert comes from
// GetCertificate and the CA pool from GetConfigForClient, and the config
// names ALPN itself so the per-client clone keeps h2.
func TestNewConnectionServer_TLSConfigHooks(t *testing.T) {
	t.Parallel()
	_, cfg := connectionTestSetup(t)
	srv, err := NewConnectionServer(cfg, http.NotFoundHandler())
	require.NoError(t, err)
	tc := srv.TLSConfig
	require.NotNil(t, tc.GetCertificate)
	require.NotNil(t, tc.GetConfigForClient)
	assert.Empty(t, tc.Certificates)
	assert.Equal(t, []string{"h2", "http/1.1"}, tc.NextProtos)

	got, err := tc.GetConfigForClient(&tls.ClientHelloInfo{})
	require.NoError(t, err)
	require.NotNil(t, got)
	assert.Equal(t, tc.MinVersion, got.MinVersion)
	assert.Equal(t, tc.ClientAuth, got.ClientAuth)
	assert.Equal(t, tc.NextProtos, got.NextProtos)
	assert.NotNil(t, got.ClientCAs)
	assert.NotNil(t, got.GetCertificate)
	assert.Nil(t, got.GetConfigForClient)
}
