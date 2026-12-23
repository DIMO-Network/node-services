package orghost

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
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
	auth.now, auth.attemptedAt = f.clock.now, f.clock.now()
	auth.fetch = func(context.Context) ([]byte, error) {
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
		assert.ErrorContains(t, err, "refused address 127.0.0.1")
		assert.Zero(t, hits.Load())
		assert.Nil(t, remoteJWKSClient(publicAddressOnly).Transport.(*http.Transport).Proxy)
	})
	t.Run("addresses", func(t *testing.T) {
		for _, addr := range []string{
			"127.0.0.1:443", "10.1.2.3:443", "172.16.0.1:443", "192.168.1.1:443", "169.254.169.254:443", "100.64.0.1:443",
			"0.0.0.0:443", "0.1.2.3:443", "192.0.0.192:443", "198.18.0.1:443", "224.0.0.1:443", "240.0.0.1:443", "255.255.255.255:443",
			"[::]:443", "[::1]:443", "[fc00::1]:443", "[fd00:ec2::254]:443", "[fe80::1]:443", "[fe80::1%eth0]:443", "[fec0::1]:443", "[ff02::1]:443",
			"[::ffff:127.0.0.1]:443", "[::ffff:169.254.169.254]:443", "[::ffff:100.64.0.1]:443",
			"[64:ff9b::a01:203]:443", "[64:ff9b:1::a01:203]:443", "[2002:a01:203::1]:443", "not an address",
		} {
			assert.Error(t, publicAddressOnly("tcp", addr, nil), addr)
		}
		for _, addr := range []string{"8.8.8.8:443", "[2606:4700::1]:443", "[::ffff:8.8.8.8]:443", "100.128.0.1:443"} {
			assert.NoError(t, publicAddressOnly("tcp", addr, nil), addr)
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
		_, err := jwksFetch(remoteJWKSClient(allow), srv.URL+"/keys")(t.Context())
		assert.ErrorContains(t, err, "may not redirect")
		assert.Zero(t, hits.Load())
	})
	t.Run("status and size", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(make([]byte, 2<<20)) })
		srv := httptest.NewServer(mux)
		defer srv.Close()
		_, err := jwksFetch(remoteJWKSClient(allow), srv.URL+"/missing")(t.Context())
		assert.ErrorContains(t, err, "404")
		body, err := jwksFetch(remoteJWKSClient(allow), srv.URL+"/big")(t.Context())
		require.NoError(t, err)
		assert.Len(t, body, 1<<20)
	})
}
