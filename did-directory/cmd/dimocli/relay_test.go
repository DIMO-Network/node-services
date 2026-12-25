package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const relayDID = "did:dimo:abcdefghijklmnopqrstuvwx"

// fakeNode is a node's service directory, dauth and external CA on one TLS
// server, reached by their real names through the returned client. The CA signs
// what it is asked to; the real one is tested in pkg/relaycert/stepcatest.
func fakeNode(t *testing.T, listed bool) (hc *http.Client, root string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"}, DNSNames: []string{"*.acme.example"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	root = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	mux := http.NewServeMux()
	mux.HandleFunc("GET storage-node.acme.example/.well-known/index.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"services": []map[string]string{
			{"name": "Din", "url": "https://din.acme.example", "rootCertificate": root},
			{"name": "Auth", "url": "https://dauth.acme.example/signin"},
			{"name": "CAE", "url": "https://cae.acme.example", "rootCertificate": root},
		}})
	})
	mux.HandleFunc("POST dauth.acme.example/signin/challenge", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			DID, Scope, JKT string
			Audience        []string
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		assert.Equal(t, []string{"https://cae.acme.example/1.0/sign"}, req.Audience)
		if !listed {
			http.Error(w, `{"error":"relay_not_allowed"}`, http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "n1", "challenge": fmt.Sprintf(
			"dauth wants you to sign in as\n%s\n\nFor: %s\nScope: %s\nKey: %s\n\nNonce: n1", req.DID, strings.Join(req.Audience, ", "), req.Scope, req.JKT)})
	})
	mux.HandleFunc("POST dauth.acme.example/signin/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok", "expires_in": 600})
	})
	mux.HandleFunc("POST cae.acme.example/1.0/sign", func(w http.ResponseWriter, r *http.Request) {
		var req struct{ CSR, OTT string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		b, _ := pem.Decode([]byte(req.CSR))
		csr, err := x509.ParseCertificateRequest(b.Bytes)
		if !assert.NoError(t, err) || !assert.Equal(t, "tok", req.OTT) {
			return
		}
		leaf, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
			SerialNumber: big.NewInt(2), URIs: csr.URIs, NotBefore: time.Now(), NotAfter: time.Now().Add(168 * time.Hour),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, ca, csr.PublicKey, key)
		assert.NoError(t, err)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"certChain": []string{
			string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})), root}})
	})
	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}}, root
}

func TestRelayCert(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	require.NoError(t, SaveKey(relayDID, key))
	hc, root := fakeNode(t, true)
	dir := filepath.Join(t.TempDir(), "relay")

	var out bytes.Buffer
	require.NoError(t, executeRelayCert(t.Context(), hc, "acme.example", relayDID, dir, &out))
	assert.Contains(t, out.String(), "https://din.acme.example")
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "relay.crt"), filepath.Join(dir, "relay.key"))
	require.NoError(t, err)
	assert.Equal(t, relayDID, pair.Leaf.URIs[0].String())
	assert.Len(t, pair.Certificate, 2, "leaf and intermediate")
	din, err := os.ReadFile(filepath.Join(dir, "din-ca.crt"))
	require.NoError(t, err)
	assert.Equal(t, root, string(din))
	info, err := os.Stat(filepath.Join(dir, "relay.key"))
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	// The cron run replaces all three and leaves nothing else behind.
	require.NoError(t, executeRelayCert(t.Context(), hc, "acme.example", relayDID, dir, &out))
	again, err := tls.LoadX509KeyPair(filepath.Join(dir, "relay.crt"), filepath.Join(dir, "relay.key"))
	require.NoError(t, err)
	assert.NotEqual(t, pair.Certificate[0], again.Certificate[0])
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 3)

	// A node that drops the relay keeps the files as they are and says who can fix it.
	refusing, _ := fakeNode(t, false)
	err = executeRelayCert(t.Context(), refusing, "acme.example", relayDID, dir, &out)
	assert.ErrorContains(t, err, "add "+relayDID)
	kept, err := tls.LoadX509KeyPair(filepath.Join(dir, "relay.crt"), filepath.Join(dir, "relay.key"))
	require.NoError(t, err)
	assert.Equal(t, again.Certificate[0], kept.Certificate[0])
}

func TestRelayCert_Secp256k1(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	k1, err := secp256k1.GeneratePrivateKey()
	require.NoError(t, err)
	require.NoError(t, writeK1Key(keyFilePath(relayDID), relayDID, k1))
	err = executeRelayCert(t.Context(), http.DefaultClient, "acme.example", relayDID, t.TempDir(), &bytes.Buffer{})
	assert.ErrorContains(t, err, "a relay signs with P-256")
}
