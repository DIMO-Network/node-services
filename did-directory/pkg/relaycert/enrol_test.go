package relaycert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A CA that answers with a certificate for another relay, another key or
// nothing usable is refused. (A real step-ca is stepcatest's.)
func TestEnrol_ChecksTheCertificate(t *testing.T) {
	const did = "did:dimo:relay"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	var answer func(csr *x509.CertificateRequest) []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			DID, Scope, JKT, CSR string
			Audience             []string
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch r.URL.Path {
		case "/signin/challenge":
			_ = json.NewEncoder(w).Encode(map[string]string{"nonce": "n", "challenge": fmt.Sprintf(
				"dauth wants you to sign in as\n%s\n\nFor: %s\nScope: %s\nKey: %s\n\nNonce: n", req.DID, strings.Join(req.Audience, ", "), req.Scope, req.JKT)})
		case "/signin/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "t", "expires_in": 60})
		case SignPath:
			b, _ := pem.Decode([]byte(req.CSR))
			csr, err := x509.ParseCertificateRequest(b.Bytes)
			assert.NoError(t, err)
			_ = json.NewEncoder(w).Encode(map[string]any{"certChain": answer(csr)})
		}
	}))
	defer srv.Close()
	issue := func(pub any, uris ...string) []string {
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"}, NotAfter: time.Now().Add(time.Hour)}
		for _, u := range uris {
			p, err := url.Parse(u)
			require.NoError(t, err)
			tmpl.URIs = append(tmpl.URIs, p)
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, other)
		require.NoError(t, err)
		return []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	n := Node{Dauth: srv.URL, CAE: srv.URL, CAERoots: pool}

	for name, tt := range map[string]struct {
		answer  func(*x509.CertificateRequest) []string
		wantErr string
	}{
		"ours":            {func(c *x509.CertificateRequest) []string { return issue(c.PublicKey, did) }, ""},
		"another relay's": {func(c *x509.CertificateRequest) []string { return issue(c.PublicKey, "did:dimo:evil") }, "another relay or key"},
		"another's too":   {func(c *x509.CertificateRequest) []string { return issue(c.PublicKey, did, "did:dimo:evil") }, "another relay or key"},
		"no DID":          {func(c *x509.CertificateRequest) []string { return issue(c.PublicKey) }, "another relay or key"},
		"another key":     {func(*x509.CertificateRequest) []string { return issue(&other.PublicKey, did) }, "another relay or key"},
		"none":            {func(*x509.CertificateRequest) []string { return nil }, "without a certificate"},
	} {
		t.Run(name, func(t *testing.T) {
			answer = tt.answer
			cert, err := Enrol(t.Context(), srv.Client(), Identity{DID: did, Key: key}, n)
			if tt.wantErr != "" {
				assert.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, did, cert.Leaf.URIs[0].String())
		})
	}

	// A wrapped transport hides its dialer, and with it a public-address guard.
	answer = func(c *x509.CertificateRequest) []string { return issue(c.PublicKey, did) }
	_, err = Enrol(t.Context(), &http.Client{Transport: wrapped{srv.Client().Transport}}, Identity{DID: did, Key: key}, n)
	assert.ErrorContains(t, err, "needs an *http.Transport")
}

type wrapped struct{ http.RoundTripper }
