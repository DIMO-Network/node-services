package orghost

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/internal/jwks"
	"github.com/DIMO-Network/node-services/internal/publicdial"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// remoteStub stands in for the network: it records each JWKS URL fetched and
// serves the set a test gives that URL.
type remoteStub struct {
	mu   sync.Mutex
	urls []string
	sets map[string][]byte
	err  error
}

func (r *remoteStub) serve(url string, set []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sets == nil {
		r.sets = map[string][]byte{}
	}
	r.sets[url] = set
}

func (r *remoteStub) fail(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err = err
}

func (r *remoteStub) fetched() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.urls...)
}

func (r *remoteStub) newFetch(url string) func(context.Context) ([]byte, error) {
	return func(context.Context) ([]byte, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.urls = append(r.urls, url)
		if r.err != nil {
			return nil, r.err
		}
		set, ok := r.sets[url]
		if !ok {
			return nil, errors.New("404")
		}
		return set, nil
	}
}

// regFixture is an authenticator with the static issuer https://auth.test and
// one registered node, n1, on one clock the test moves.
type regFixture struct {
	auth          *JWKSAuthenticator
	static, node  *issuer
	remote        *remoteStub
	reg           *IssuerRegistry
	st            *flakyIssuers
	clock         *testClock
	staticFetches atomic.Int32
}

func newRegFixture(t *testing.T) *regFixture {
	t.Helper()
	f := &regFixture{static: newIssuer(t), node: newIssuer(t), remote: &remoteStub{}}
	f.reg, f.st, f.clock = flakyRegistry(t)
	auth, err := NewJWKSAuthenticator(f.static.jwks(), "https://auth.test", hostAudience)
	require.NoError(t, err)
	auth.Now, auth.AttemptedAt = f.clock.now, f.clock.now()
	auth.Fetch = func(context.Context) ([]byte, error) {
		f.staticFetches.Add(1)
		return f.static.jwks(), nil
	}
	auth.newRemoteFetch = f.remote.newFetch
	auth.UseRegistry(f.reg)
	f.auth = auth
	f.remote.serve(n1Issuer+"/keys", f.node.jwks())
	return f
}

// present authenticates a token signed by signer that says it is from iss,
// for did, bound to the static issuer's holder.
func (f *regFixture) present(t *testing.T, signer *issuer, iss, did string) (Identity, error) {
	t.Helper()
	claims := signer.claims(did, "read")
	claims["iss"] = iss
	claims["cnf"] = map[string]string{"jkt": f.static.holder.Thumbprint()}
	token := signer.token(t, claims)
	proof, err := f.static.holder.Proof(http.MethodPost, hostAudience+"/authorize", token, time.Now())
	require.NoError(t, err)
	return f.auth.Authenticate(t.Context(), Credentials{Authorization: "DPoP " + token, Proof: proof, Method: http.MethodPost, Path: "/authorize"})
}

func (f *regFixture) nodeToken(t *testing.T, did string) (Identity, error) {
	t.Helper()
	return f.present(t, f.node, n1Issuer, did)
}

func (f *regFixture) staticToken(t *testing.T, did string) (Identity, error) {
	t.Helper()
	return f.present(t, f.static, "https://auth.test", did)
}

func TestMultiIssuer_RegisteredIssuerAccepted(t *testing.T) {
	f := newRegFixture(t)
	id, err := f.nodeToken(t, din1DID)
	require.NoError(t, err)
	assert.Equal(t, Identity{DID: din1DID, Scopes: []string{"read"}, Node: "n1"}, id)
	assert.Equal(t, []string{n1Issuer + "/keys"}, f.remote.fetched())

	id, err = f.staticToken(t, "did:dimo:alice")
	require.NoError(t, err)
	assert.Empty(t, id.Node, "the static issuer's tokens name no node")
}

// An iss nobody registered costs a decode: no fetch anywhere, whatever its kid.
func TestMultiIssuer_UnknownIssuerNeverFetched(t *testing.T) {
	f := newRegFixture(t)
	f.clock.advance(2 * time.Minute) // an unknown kid would now be worth a fetch
	require.NoError(t, f.reg.Reload(t.Context()))
	stranger := newIssuer(t)
	stranger.kid = "random"
	for _, iss := range []string{"https://attacker.example/signin", n1Issuer + "/", ""} {
		_, err := f.present(t, stranger, iss, din1DID)
		assert.ErrorIs(t, err, ErrUnauthenticated, iss)
	}
	assert.Empty(t, f.remote.fetched())
	assert.Zero(t, f.staticFetches.Load())
}

func TestMultiIssuer_SubMustBeRegisteredForItsIssuer(t *testing.T) {
	f := newRegFixture(t)
	for _, did := range []string{"did:dimo:org", "did:dimo:alice", "did:dimo:din2"} {
		_, err := f.nodeToken(t, did)
		assert.ErrorIs(t, err, ErrUnauthenticated, did)
		assert.ErrorContains(t, err, "sub is not registered", did)
	}
}

func TestMultiIssuer_KeysDoNotCrossIssuers(t *testing.T) {
	f := newRegFixture(t)
	require.Equal(t, f.static.kid, f.node.kid, "one kid, two keys")
	_, err := f.present(t, f.static, n1Issuer, din1DID)
	assert.ErrorIs(t, err, ErrUnauthenticated)
	_, err = f.present(t, f.node, "https://auth.test", din1DID)
	assert.ErrorIs(t, err, ErrUnauthenticated)
}

func TestMultiIssuer_DeletedIssuerStopsAfterReload(t *testing.T) {
	f := newRegFixture(t)
	_, err := f.nodeToken(t, din1DID)
	require.NoError(t, err)
	before := f.remote.fetched()

	// Another replica removes the node.
	_, err = f.st.DeleteIssuer(t.Context(), "n1")
	require.NoError(t, err)
	require.NoError(t, f.reg.Reload(t.Context()))
	_, err = f.nodeToken(t, din1DID)
	assert.ErrorIs(t, err, ErrUnauthenticated, "its keys are still cached, and no longer count")
	assert.Equal(t, before, f.remote.fetched())
}

// A replica that cannot read the registry refuses registered issuers, and only
// them.
func TestMultiIssuer_StaleSnapshotRefusesRegisteredOnly(t *testing.T) {
	f := newRegFixture(t)
	_, err := f.nodeToken(t, din1DID)
	require.NoError(t, err)
	before := f.remote.fetched()

	f.st.fail(errors.New("db down"))
	f.clock.advance(100 * time.Second)
	require.Error(t, f.reg.Reload(t.Context()))
	f.clock.advance(51 * time.Second)
	_, err = f.nodeToken(t, din1DID)
	assert.ErrorIs(t, err, ErrUnauthenticated)
	assert.Equal(t, before, f.remote.fetched())
	_, err = f.staticToken(t, dauthDID)
	assert.NoError(t, err)

	f.st.fail(nil)
	require.NoError(t, f.reg.Reload(t.Context()))
	_, err = f.nodeToken(t, din1DID)
	assert.NoError(t, err)
}

func TestMultiIssuer_JWKSURLChangeRefetches(t *testing.T) {
	f := newRegFixture(t)
	_, err := f.nodeToken(t, din1DID)
	require.NoError(t, err)

	rotated := newIssuer(t)
	rotated.kid = "k2"
	const v2 = "https://dauth.n1.example/v2/keys"
	f.remote.serve(v2, rotated.jwks())
	reg := nodeReg("n1", din1DID)
	reg.JWKSURL = v2
	_, err = f.reg.Put(t.Context(), reg)
	require.NoError(t, err)
	_, err = f.present(t, rotated, n1Issuer, din1DID)
	require.NoError(t, err)
	urls := f.remote.fetched()
	assert.Equal(t, v2, urls[len(urls)-1])
	_, err = f.nodeToken(t, din1DID)
	assert.ErrorIs(t, err, ErrUnauthenticated, "the old URL's keys went with it")
}

// A registered issuer's key set is refreshed by the static issuer's rules
// (TestJWKS_FailedFetchIsAnAttempt, TestJWKS_RemovedKeyDropsWithinTheTTL).
func TestMultiIssuer_RefreshRulesMatchStatic(t *testing.T) {
	advance := func(t *testing.T, f *regFixture, d time.Duration) {
		t.Helper()
		f.clock.advance(d)
		require.NoError(t, f.reg.Reload(t.Context()))
	}
	t.Run("failed fetch is an attempt", func(t *testing.T) {
		f := newRegFixture(t)
		f.remote.fail(errors.New("customer dauth is down"))
		stranger := newIssuer(t)
		stranger.kid = "random"
		for range 20 {
			_, err := f.present(t, stranger, n1Issuer, din1DID)
			assert.ErrorIs(t, err, ErrUnauthenticated)
		}
		assert.Len(t, f.remote.fetched(), 1, "one attempt, however many requests")
		advance(t, f, 61*time.Second)
		_, err := f.present(t, stranger, n1Issuer, din1DID)
		assert.ErrorIs(t, err, ErrUnauthenticated)
		assert.Len(t, f.remote.fetched(), 2)

		f.remote.fail(nil)
		advance(t, f, 61*time.Second)
		_, err = f.nodeToken(t, din1DID)
		assert.NoError(t, err, "back once its dauth is")
	})
	t.Run("removed key drops within the TTL", func(t *testing.T) {
		f := newRegFixture(t)
		next := newIssuer(t)
		next.kid = "k2"
		_, err := f.nodeToken(t, din1DID)
		require.NoError(t, err)
		f.remote.serve(n1Issuer+"/keys", next.jwks())
		advance(t, f, 4*time.Minute)
		_, err = f.nodeToken(t, din1DID)
		assert.NoError(t, err, "inside the TTL the cached set still holds it")
		advance(t, f, time.Minute)
		_, err = f.nodeToken(t, din1DID)
		assert.ErrorIs(t, err, ErrUnauthenticated, "past it the set is fetched again")
		_, err = f.present(t, next, n1Issuer, din1DID)
		assert.NoError(t, err)
	})
	t.Run("concurrent requests share one fetch", func(t *testing.T) {
		f := newRegFixture(t)
		var wg sync.WaitGroup
		var ok atomic.Int32
		for range 20 {
			wg.Go(func() {
				if _, err := f.nodeToken(t, din1DID); err == nil {
					ok.Add(1)
				}
			})
		}
		wg.Wait()
		assert.Len(t, f.remote.fetched(), 1)
		assert.Equal(t, int32(20), ok.Load())
	})
}

// A customer's dauth presents DIMO's dauth DID, and gets neither DIMO's
// unlimited budget nor anybody else's share.
func TestMultiIssuer_RegisteredSubjectsAreBounded(t *testing.T) {
	f := newRegFixture(t)
	f.auth.UseProofStore(store.NewMemoryProofs(0), 1, []string{dauthDID})
	_, err := f.nodeToken(t, dauthDID)
	require.NoError(t, err)
	_, err = f.nodeToken(t, dauthDID)
	assert.ErrorIs(t, err, ErrRateLimited)
	for range 3 {
		_, err = f.staticToken(t, dauthDID)
		assert.NoError(t, err, "the static issuer's dauth is unbounded")
	}
	_, err = f.nodeToken(t, din1DID)
	assert.NoError(t, err, "a budget of its own")
	_, err = f.staticToken(t, din1DID)
	assert.NoError(t, err, "and not the one the static issuer's token for that DID has")
}

// Every node's dauth is did:dimo:dauth, so its share is counted per node: one
// node that spends its own leaves the others theirs.
func TestMultiIssuer_BudgetIsPerNode(t *testing.T) {
	f := newRegFixture(t)
	n2 := newIssuer(t)
	reg2 := nodeReg("n2", "did:dimo:din2")
	f.remote.serve(reg2.JWKSURL, n2.jwks())
	_, err := f.reg.Put(t.Context(), reg2)
	require.NoError(t, err)
	f.auth.UseProofStore(store.NewMemoryProofs(0), 2, []string{dauthDID})
	for range 2 {
		_, err = f.nodeToken(t, dauthDID)
		require.NoError(t, err)
	}
	_, err = f.nodeToken(t, dauthDID)
	require.ErrorIs(t, err, ErrRateLimited)
	for range 2 {
		_, err = f.present(t, n2, reg2.DauthIssuer, dauthDID)
		assert.NoError(t, err, "n2 has its own share")
	}
	_, err = f.present(t, n2, reg2.DauthIssuer, dauthDID)
	assert.ErrorIs(t, err, ErrRateLimited)
}

func TestRemoteJWKS_RefusesPrivateAndRedirects(t *testing.T) {
	t.Run("private address", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
		defer srv.Close()
		auth, err := NewJWKSAuthenticator(newIssuer(t).jwks(), "https://auth.test", hostAudience)
		require.NoError(t, err)
		// Even when the environment names a proxy, which would dial for it.
		t.Setenv("HTTPS_PROXY", srv.URL)
		_, err = auth.newRemoteFetch(srv.URL)(t.Context())
		assert.ErrorContains(t, err, "127.0.0.1 is not a public address")
		assert.Zero(t, hits.Load())
		assert.Nil(t, remoteJWKSClient(publicdial.Control).Transport.(*http.Transport).Proxy)
	})
	t.Run("addresses", func(t *testing.T) {
		for _, addr := range []string{
			"127.0.0.1:443", "10.1.2.3:443", "172.16.0.1:443", "192.168.1.1:443", "169.254.169.254:443", "100.64.0.1:443",
			"0.0.0.0:443", "0.1.2.3:443", "192.0.0.192:443", "198.18.0.1:443", "224.0.0.1:443", "240.0.0.1:443", "255.255.255.255:443",
			"[::]:443", "[::1]:443", "[fc00::1]:443", "[fd00:ec2::254]:443", "[fe80::1]:443", "[fe80::1%eth0]:443", "[fec0::1]:443", "[ff02::1]:443",
			"[::ffff:127.0.0.1]:443", "[::ffff:169.254.169.254]:443", "[::ffff:100.64.0.1]:443",
			"[64:ff9b::a01:203]:443", "[64:ff9b:1::a01:203]:443", "[2002:a01:203::1]:443", "not an address",
		} {
			assert.Error(t, publicdial.Control("tcp", addr, nil), addr)
		}
		for _, addr := range []string{"8.8.8.8:443", "[2606:4700::1]:443", "[::ffff:8.8.8.8]:443", "100.128.0.1:443"} {
			assert.NoError(t, publicdial.Control("tcp", addr, nil), addr)
		}
	})
	allow := func(string, string, syscall.RawConn) error { return nil }
	t.Run("redirect", func(t *testing.T) {
		var hits atomic.Int32
		mux := http.NewServeMux()
		mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) })
		mux.HandleFunc("/elsewhere", func(http.ResponseWriter, *http.Request) { hits.Add(1) })
		srv := httptest.NewServer(mux)
		defer srv.Close()
		_, err := jwks.Fetch(remoteJWKSClient(allow), srv.URL+"/keys", 1<<20)(t.Context())
		assert.EqualError(t, err, "fetch JWKS: 302 Found", "and the error does not repeat the Location")
		assert.Zero(t, hits.Load())
	})
	t.Run("headers", func(t *testing.T) {
		for size, ok := range map[int]bool{maxRemoteHeaderBytes / 2: true, 2 * maxRemoteHeaderBytes: false} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Filler", strings.Repeat("a", size))
				_, _ = w.Write([]byte("{}"))
			}))
			defer srv.Close()
			_, err := jwks.Fetch(remoteJWKSClient(allow), srv.URL, 1<<20)(t.Context())
			assert.Equal(t, ok, err == nil, "%d bytes: %v", size, err)
		}
	})
	t.Run("a node's set has 64 KiB at most", func(t *testing.T) {
		for size, ok := range map[int]bool{64 << 10: true, 64<<10 + 1: false} {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, size)) }))
			defer srv.Close()
			_, err := fetchRemoteJWKS(remoteJWKSClient(allow), srv.URL)(t.Context())
			assert.Equal(t, ok, err == nil, "%d bytes: %v", size, err)
		}
	})
	t.Run("status and size", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 2<<20)) })
		srv := httptest.NewServer(mux)
		defer srv.Close()
		_, err := jwks.Fetch(remoteJWKSClient(allow), srv.URL+"/missing", 1<<20)(t.Context())
		assert.ErrorContains(t, err, "404")
		body, err := jwks.Fetch(remoteJWKSClient(allow), srv.URL+"/big", 2<<20)(t.Context())
		require.NoError(t, err)
		assert.Len(t, body, 2<<20)
		_, err = jwks.Fetch(remoteJWKSClient(allow), srv.URL+"/big", 2<<20-1)(t.Context())
		assert.ErrorContains(t, err, "more than", "refused, not cut short")
	})
}

// rsaJWK is a JWKS entry with the modulus and exponent given.
func rsaJWK(kid string, n, e *big.Int) map[string]string {
	b64 := base64.RawURLEncoding.EncodeToString
	return map[string]string{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": b64(n.Bytes()), "e": b64(e.Bytes())}
}

func rsaSet(t *testing.T, keys ...map[string]string) []byte {
	t.Helper()
	out, err := json.Marshal(map[string]any{"keys": keys})
	require.NoError(t, err)
	return out
}

// issuerOf is an issuer whose key has bits bits.
func issuerOf(t *testing.T, kid string, bits int) *issuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	return &issuer{key: key, kid: kid, holder: newIssuer(t).holder}
}

// oddOf is an odd number of exactly bits bits.
func oddOf(bits uint) *big.Int {
	n := new(big.Int).Lsh(big.NewInt(1), bits-1)
	return n.SetBit(n, 0, 1)
}

// A customer writes its own JWKS, so a key that would make every check slow is
// not taken from one; the good keys beside it still are.
func TestParseRemoteJWKS_KeyLimits(t *testing.T) {
	e := big.NewInt(65537)
	const maxE = 1<<31 - 1
	for name, c := range map[string]struct {
		n, e *big.Int
		ok   bool
	}{
		"2048 bits":           {oddOf(2048), e, true},
		"4096 bits":           {oddOf(4096), e, true},
		"2047 bits":           {oddOf(2047), e, false},
		"1024 bits":           {oddOf(1024), e, false},
		"no modulus":          {new(big.Int), e, false},
		"4097 bits":           {oddOf(4097), e, false},
		"65536 bits":          {oddOf(65536), e, false},
		"exponent 3":          {oddOf(2048), big.NewInt(3), true},
		"exponent 2^31-1":     {oddOf(2048), big.NewInt(maxE), true},
		"exponent 0":          {oddOf(2048), new(big.Int), false},
		"exponent 1":          {oddOf(2048), big.NewInt(1), false},
		"even exponent":       {oddOf(2048), big.NewInt(65536), false},
		"exponent 2^31+1":     {oddOf(2048), big.NewInt(maxE + 2), false},
		"exponent past int64": {oddOf(2048), new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 64), big.NewInt(3)), false},
	} {
		var buf lockedBuffer
		keys, err := parseRemoteJWKS(rsaSet(t, rsaJWK("good", oddOf(2048), e), rsaJWK("k", c.n, c.e)), n1Issuer, zerolog.New(&buf))
		require.NoError(t, err, name)
		assert.Contains(t, keys, "good", name)
		if c.ok {
			require.Contains(t, keys, "k", name)
			assert.Equal(t, c.e.Int64(), int64(keys["k"].E), name)
			assert.Empty(t, buf.lines(t), name)
			continue
		}
		assert.NotContains(t, keys, "k", name)
		lines := buf.lines(t)
		require.Len(t, lines, 1, name)
		assert.Equal(t, n1Issuer, lines[0]["dauth_issuer"], name)
		assert.Equal(t, float64(1), lines[0]["skipped"], name)

		_, err = parseRemoteJWKS(rsaSet(t, rsaJWK("k", c.n, c.e)), n1Issuer, zerolog.Nop())
		assert.Error(t, err, "%s: a set with no usable key is no set", name)
	}

	bad := rsaJWK("k", oddOf(2048), e)
	bad["n"] = "not base64!"
	keys, err := parseRemoteJWKS(rsaSet(t, bad, rsaJWK("good", oddOf(2048), e)), n1Issuer, zerolog.Nop())
	require.NoError(t, err)
	assert.Len(t, keys, 1)
}

func TestParseRemoteJWKS_KeyCount(t *testing.T) {
	var set []map[string]string
	for i := range maxRemoteKeys + 5 {
		set = append(set, rsaJWK(fmt.Sprintf("k%02d", i), oddOf(2048), big.NewInt(65537)))
	}
	var buf lockedBuffer
	keys, err := parseRemoteJWKS(rsaSet(t, set[:maxRemoteKeys]...), n1Issuer, zerolog.New(&buf))
	require.NoError(t, err)
	assert.Len(t, keys, maxRemoteKeys)
	assert.Empty(t, buf.lines(t))

	keys, err = parseRemoteJWKS(rsaSet(t, set...), n1Issuer, zerolog.New(&buf))
	require.NoError(t, err)
	assert.Len(t, keys, maxRemoteKeys)
	assert.Contains(t, keys, "k15")
	assert.NotContains(t, keys, "k16")
	lines := buf.lines(t)
	require.Len(t, lines, 1, "one line, however many keys")
	assert.Equal(t, float64(5), lines[0]["skipped"])
}

// The limits hold where tokens are checked, and only for registered issuers.
func TestMultiIssuer_KeySizes(t *testing.T) {
	for _, bits := range []int{2048, 4096} {
		f := newRegFixture(t)
		node := issuerOf(t, "k1", bits)
		f.remote.serve(n1Issuer+"/keys", node.jwks())
		_, err := f.present(t, node, n1Issuer, din1DID)
		assert.NoError(t, err, bits)
	}
	huge := issuerOf(t, "k1", 4104)
	f := newRegFixture(t)
	f.remote.serve(n1Issuer+"/keys", huge.jwks())
	_, err := f.present(t, huge, n1Issuer, din1DID)
	assert.ErrorIs(t, err, ErrUnauthenticated)
	assert.ErrorContains(t, err, "unknown signing key")

	// The home issuer is this host's own config: whatever dauth serves works.
	home, err := NewJWKSAuthenticator(huge.jwks(), "https://auth.test", hostAudience)
	require.NoError(t, err)
	_, err = home.Authenticate(t.Context(), credFor(t, huge, "did:dimo:alice", "/me/roles"))
	assert.NoError(t, err)
}

func TestMultiIssuer_SignatureLength(t *testing.T) {
	f := newRegFixture(t)
	for _, iss := range []struct {
		signer *issuer
		url    string
	}{{f.node, n1Issuer}, {f.static, "https://auth.test"}} {
		claims := iss.signer.claims(din1DID, "read")
		claims["iss"] = iss.url
		claims["cnf"] = map[string]string{"jkt": f.static.holder.Thumbprint()}
		token := iss.signer.token(t, claims)
		i := strings.LastIndex(token, ".") + 1
		sig, err := base64.RawURLEncoding.DecodeString(token[i:])
		require.NoError(t, err)
		for name, bad := range map[string][]byte{
			"empty": {}, "short": sig[1:], "long": append([]byte{0}, sig...), "huge": make([]byte, 1<<16),
		} {
			tampered := token[:i] + base64.RawURLEncoding.EncodeToString(bad)
			proof, err := f.static.holder.Proof(http.MethodPost, hostAudience+"/authorize", tampered, time.Now())
			require.NoError(t, err)
			_, err = f.auth.Authenticate(t.Context(), Credentials{Authorization: "DPoP " + tampered, Proof: proof, Method: http.MethodPost, Path: "/authorize"})
			assert.ErrorIs(t, err, ErrUnauthenticated, name)
			assert.ErrorContains(t, err, "invalid signature", name)
		}
	}
}

// Random kids cost a registered issuer's host one fetch a minute, also when
// every fetch succeeds.
func TestMultiIssuer_UnknownKidRefetchIsBounded(t *testing.T) {
	f := newRegFixture(t)
	_, err := f.nodeToken(t, din1DID)
	require.NoError(t, err)
	for minute := range 3 {
		for i := range 20 {
			stranger := *f.node
			stranger.kid = fmt.Sprintf("random-%d-%d", minute, i)
			_, err := f.present(t, &stranger, n1Issuer, din1DID)
			assert.ErrorIs(t, err, ErrUnauthenticated)
		}
		assert.Len(t, f.remote.fetched(), 1+minute, "minute %d", minute)
		f.clock.advance(jwksRefreshInterval)
		require.NoError(t, f.reg.Reload(t.Context()))
	}
}

// One customer's dauth that hangs holds up its own tokens and nobody else's.
func TestMultiIssuer_SlowIssuerBlocksOnlyItself(t *testing.T) {
	f := newRegFixture(t)
	n2 := newIssuer(t)
	reg2 := nodeReg("n2", "did:dimo:din2")
	f.remote.serve(reg2.JWKSURL, n2.jwks())
	_, err := f.reg.Put(t.Context(), reg2)
	require.NoError(t, err)

	started, release := make(chan struct{}), make(chan struct{})
	f.auth.newRemoteFetch = func(url string) func(context.Context) ([]byte, error) {
		fetch := f.remote.newFetch(url)
		if url != n1Issuer+"/keys" {
			return fetch
		}
		return func(ctx context.Context) ([]byte, error) {
			close(started)
			<-release
			return fetch(ctx)
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		_, err := f.nodeToken(t, din1DID)
		assert.NoError(t, err, "served once its dauth answers")
	})
	<-started
	_, err = f.present(t, n2, reg2.DauthIssuer, "did:dimo:din2")
	assert.NoError(t, err)
	_, err = f.staticToken(t, dauthDID)
	assert.NoError(t, err)
	close(release)
	wg.Wait()
}

// A node retired because its key leaked, then registered again at the same
// address, is not trusted under the old key: not even while its new dauth
// cannot be reached, nor on a replica that never saw it gone.
func TestMultiIssuer_RegisteredAgainForgetsItsKeys(t *testing.T) {
	reg := nodeReg("n1", din1DID)
	for name, again := range map[string]func(t *testing.T, f *regFixture){
		"deleted, then registered": func(t *testing.T, f *regFixture) {
			_, err := f.reg.Delete(t.Context(), "n1")
			require.NoError(t, err)
			assert.Empty(t, f.auth.remote, "the keys go with the registration")
			_, err = f.reg.Put(t.Context(), reg)
			require.NoError(t, err)
		},
		"both between two reloads": func(t *testing.T, f *regFixture) {
			_, err := f.st.DeleteIssuer(t.Context(), "n1")
			require.NoError(t, err)
			_, err = f.st.PutIssuer(t.Context(), reg)
			require.NoError(t, err)
			require.NoError(t, f.reg.Reload(t.Context()))
		},
		"replaced": func(t *testing.T, f *regFixture) {
			other := nodeReg("n1", din1DID, "did:dimo:another")
			_, err := f.reg.Put(t.Context(), other)
			require.NoError(t, err)
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRegFixture(t)
			_, err := f.nodeToken(t, din1DID)
			require.NoError(t, err)
			require.NoError(t, f.reg.Reload(t.Context()))
			require.Len(t, f.auth.remote, 1, "a reload that changes nothing keeps them")

			f.remote.fail(errors.New("the new dauth is not up yet"))
			again(t, f)
			_, err = f.nodeToken(t, din1DID)
			assert.ErrorIs(t, err, ErrUnauthenticated, "the leaked key")

			f.remote.fail(nil)
			rebuilt := newIssuer(t)
			f.remote.serve(n1Issuer+"/keys", rebuilt.jwks())
			f.clock.advance(61 * time.Second)
			require.NoError(t, f.reg.Reload(t.Context()))
			_, err = f.present(t, rebuilt, n1Issuer, din1DID)
			assert.NoError(t, err)
			_, err = f.nodeToken(t, din1DID)
			assert.ErrorIs(t, err, ErrUnauthenticated)
		})
	}
}

// node-control registers every node again once a day. That is no other node: its
// keys stay good, also when its dauth can't be reached just then.
func TestMultiIssuer_SameRegistrationKeepsItsKeys(t *testing.T) {
	f := newRegFixture(t)
	_, err := f.nodeToken(t, din1DID)
	require.NoError(t, err)
	f.remote.fail(errors.New("down"))
	again := nodeReg("n1", din1DID)
	again.UpdatedAt = time.Now().Add(24 * time.Hour)
	_, err = f.reg.Put(t.Context(), again)
	require.NoError(t, err)
	_, err = f.nodeToken(t, din1DID)
	assert.NoError(t, err)
}

// Why a node's tokens are refused is in the log, once per fetch.
func TestMultiIssuer_FailedFetchIsLogged(t *testing.T) {
	f := newRegFixture(t)
	var buf lockedBuffer
	f.reg.log = zerolog.New(&buf)
	f.remote.fail(errors.New("refused address 10.1.2.3"))
	for range 5 {
		_, err := f.nodeToken(t, din1DID)
		require.ErrorIs(t, err, ErrUnauthenticated)
	}
	require.Eventually(t, func() bool { return len(buf.lines(t)) > 0 }, 5*time.Second, time.Millisecond)
	lines := buf.lines(t)
	require.Len(t, lines, 1)
	assert.Equal(t, "warn", lines[0]["level"])
	assert.Equal(t, n1Issuer, lines[0]["dauth_issuer"])
	assert.Contains(t, lines[0]["error"], "refused address 10.1.2.3")
}

func TestRemoteJWKS_SetAtEveryLimitFits(t *testing.T) {
	var set []map[string]string
	for i := range maxRemoteKeys {
		set = append(set, rsaJWK(fmt.Sprintf("%064d", i), oddOf(maxRemoteRSABits), big.NewInt(1<<31-1)))
	}
	assert.Less(t, 2*len(rsaSet(t, set...)), maxRemoteJWKSBytes)
}
