package exchange

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/dauth/internal/keyset"
	"github.com/DIMO-Network/node-services/dauth/internal/oidc"
	"github.com/DIMO-Network/node-services/dauth/internal/signin/token"
	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/golang-jwt/jwt/v5"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	signinIssuer   = "https://auth.test/signin"
	exchangeIssuer = "https://auth.test/exchange"
	callerDID      = "did:dimo:renter"
	vehicleDID     = "did:dimo:car"
	grantURI       = "at://did:dimo:avis/network.dimo.delegation/booking1:history"
	exchangeURL    = "https://auth.test/exchange"
)

// errDirectoryDown stands in for the directory being unreachable.
var errDirectoryDown = errors.New("directory down")

// didKeys is a KeyVerifier over keys registered in the test, standing in for
// DID documents in the directory.
type didKeys struct {
	mu   sync.Mutex
	keys map[string]*ecdsa.PublicKey // did#fragment
	down bool
}

func (d *didKeys) Verify(_ context.Context, did, fragment string, data []byte, sig string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.down {
		return errDirectoryDown
	}
	pub, ok := d.keys[did+"#"+fragment]
	if !ok {
		return errors.New("no such verification method")
	}
	raw, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || len(raw) != 64 {
		return errors.New("bad signature encoding")
	}
	sum := sha256.Sum256(data)
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
		return errors.New("invalid signature")
	}
	return nil
}

// app is an app DID with a #signing key the fake directory lists.
type app struct {
	did string
	key *ecdsa.PrivateKey
}

func (e *env) newApp(t *testing.T, did string) *app {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	e.keys.mu.Lock()
	e.keys.keys[did+"#signing"] = &key.PublicKey
	e.keys.mu.Unlock()
	return &app{did: did, key: key}
}

// assertion signs a client assertion for the request whose DPoP key is jkt,
// with any claim in override replacing the default.
func (a *app) assertion(t *testing.T, jkt string, override map[string]any) string {
	t.Helper()
	now := time.Now()
	claims := map[string]any{
		"iss": a.did, "sub": a.did, "aud": exchangeURL, "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(),
		"jti": base64.RawURLEncoding.EncodeToString(big.NewInt(now.UnixNano()).Bytes()), "cnf": map[string]string{"jkt": jkt},
	}
	for k, v := range override {
		claims[k] = v
	}
	b64 := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": a.did + "#signing"})
	c, _ := json.Marshal(claims)
	input := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(input))
	r, sv, err := ecdsa.Sign(rand.Reader, a.key, sum[:])
	require.NoError(t, err)
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	sv.FillBytes(sig[32:])
	return input + "." + b64(sig)
}

func newKeySet(t *testing.T) (*keyset.KeySet, *rsa.PublicKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	ks, err := keyset.Load([]string{string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	require.NoError(t, err)
	return ks, &key.PublicKey
}

// fakeHost is an org host that answers /authorize with a canned response and
// records what it was asked.
type fakeHost struct {
	t      *testing.T
	status int
	body   any
	// retryAfter is the answer's Retry-After header, when set.
	retryAfter string
	requests   []AuthorizeRequest
	auth       []string
}

func (f *fakeHost) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	require.Equal(f.t, "/authorize", r.URL.Path)
	var req AuthorizeRequest
	require.NoError(f.t, json.NewDecoder(r.Body).Decode(&req))
	f.requests = append(f.requests, req)
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	w.Header().Set("Content-Type", "application/json")
	if f.retryAfter != "" {
		w.Header().Set("Retry-After", f.retryAfter)
	}
	w.WriteHeader(f.status)
	_ = json.NewEncoder(w).Encode(f.body)
}

type env struct {
	ts          *httptest.Server
	handler     *Handler
	host        *fakeHost
	hostSrv     *httptest.Server
	signin      *token.Issuer
	exchangePub *rsa.PublicKey
	key         *dpop.Key
	keys        *didKeys
	now         time.Time
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWithLimit(t, httpmw.RateLimit{})
}

// newEnvWithLimit is newEnv with limit on POST /exchange.
func newEnvWithLimit(t *testing.T, limit httpmw.RateLimit) *env {
	t.Helper()
	signinKeys, _ := newKeySet(t)
	exchangeKeys, exchangePub := newKeySet(t)
	signinJWKS, err := signinKeys.JWKS()
	require.NoError(t, err)
	identity, err := NewIdentityVerifier(signinJWKS, signinIssuer, exchangeURL)
	require.NoError(t, err)
	wk, err := oidc.NewWellKnown(oidc.Config{Issuer: exchangeIssuer, JWKSURI: exchangeIssuer + "/keys", Keys: exchangeKeys})
	require.NoError(t, err)

	host := &fakeHost{t: t, status: http.StatusOK}
	keys := &didKeys{keys: map[string]*ecdsa.PublicKey{}}
	hostSrv := httptest.NewServer(host)
	t.Cleanup(hostSrv.Close)

	now := time.Date(2026, 9, 22, 12, 0, 0, 0, time.UTC)
	selfKey, err := dpop.GenerateKey()
	require.NoError(t, err)
	signin := token.NewIssuer(token.Config{Keys: signinKeys, Issuer: signinIssuer, Audience: []string{"dimo"}, TTL: time.Hour})
	cfg := Config{
		Issuer: exchangeIssuer, Audience: []string{"dq", "din"}, DauthDID: "did:dimo:dauth",
		LiveTTL: 5 * time.Minute, HistoricalTTL: 2 * time.Hour,
	}
	h := &Handler{
		Config: cfg, Keys: exchangeKeys,
		Host: &OrgHost{BaseURL: hostSrv.URL, Key: selfKey, Identity: func(ctx context.Context) (string, error) {
			tok, _, err := signin.IssueFor(token.Request{DID: cfg.DauthDID, Audience: []string{hostSrv.URL}, Scopes: []string{"read"}, JKT: selfKey.Thumbprint()}, 5*time.Minute)
			return tok, err
		}},
		Assertions: &AssertionVerifier{
			Keys: keys, Audience: exchangeURL,
			IsUnavailable: func(err error) bool { return errors.Is(err, errDirectoryDown) },
		},
		DPoP: dpop.NewVerifier(), ExchangeURL: exchangeURL, Log: zerolog.Nop(),
		Now: func() time.Time { return now },
	}
	surface := NewSurface(h, identity, wk, nil, limit)
	mux := http.NewServeMux()
	mux.Handle("POST /exchange", surface.Exchange)
	mux.Handle("/exchange/", http.StripPrefix("/exchange", surface.WellKnown))
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	return &env{ts: ts, handler: h, host: host, hostSrv: hostSrv, signin: signin, exchangePub: exchangePub, key: key, keys: keys, now: now}
}

// identity is did's identity token addressed to the exchange, with the read
// scope and bound to the env's DPoP key.
func (e *env) identity(t *testing.T, did string) string {
	t.Helper()
	return e.issue(t, token.Request{DID: did, Audience: []string{exchangeURL}})
}

// issue mints an identity token for req, filling in the read scope and the
// env's key where req leaves them empty.
func (e *env) issue(t *testing.T, req token.Request) string {
	t.Helper()
	if req.Scopes == nil {
		req.Scopes = []string{"read"}
	}
	if req.JKT == "" {
		req.JKT = e.key.Thumbprint()
	}
	if req.VM == "" {
		req.VM = "signing"
	}
	tok, _, err := e.signin.Issue(req)
	require.NoError(t, err)
	return tok
}

// exchange posts body with the identity token and a fresh proof (or none
// when proof is false).
func (e *env) exchange(t *testing.T, identity string, proof bool, body any) (int, map[string]any) {
	t.Helper()
	resp, out := e.exchangeResponse(t, identity, proof, body)
	return resp.StatusCode, out
}

// exchangeResponse is exchange returning the whole response, for its headers.
func (e *env) exchangeResponse(t *testing.T, identity string, proof bool, body any) (*http.Response, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, e.ts.URL+"/exchange", bytes.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	if identity != "" {
		req.Header.Set("Authorization", "DPoP "+identity)
	}
	if proof {
		p, err := e.key.Proof(http.MethodPost, "https://auth.test/exchange", identity, time.Now())
		require.NoError(t, err)
		req.Header.Set(dpop.HeaderName, p)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(data, &out), string(data))
	return resp, out
}

func (e *env) parse(t *testing.T, signed string) *tokenclaims.Token {
	t.Helper()
	var claims tokenclaims.Token
	_, err := jwt.NewParser(jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(exchangeIssuer), jwt.WithAudience("dq"),
		jwt.WithTimeFunc(func() time.Time { return e.now.Add(time.Minute) })).
		ParseWithClaims(signed, &claims, func(*jwt.Token) (any, error) { return e.exchangePub, nil })
	require.NoError(t, err)
	require.NoError(t, claims.Validate())
	return &claims
}

var request = map[string]any{"grant": grantURI, "vehicle": vehicleDID, "abilities": []string{"telemetry:read", "location:precise", "command:unlock"}}

// With no grant the caller asks as the vehicle's controller: the host is
// asked with no uri, and the token's chain starts at the opening.
func TestExchangeAsController(t *testing.T) {
	e := newEnv(t)
	opening := "at://" + callerDID + "/network.dimo.org.vehicleControl/" + vehicleDID
	e.host.body = map[string]any{
		"vehicle":    vehicleDID,
		"historical": map[string]any{"telemetry:read": [][]any{{"2026-09-01T00:00:00Z", nil}}},
		"chain":      []string{opening},
		"at":         e.now,
	}
	status, body := e.exchange(t, e.identity(t, callerDID), true, map[string]any{"vehicle": vehicleDID, "abilities": []string{"telemetry:read"}})
	require.Equal(t, http.StatusOK, status, body)
	claims := e.parse(t, body["token"].(string))
	require.Len(t, claims.Grants, 1)
	assert.Equal(t, []string{opening}, claims.Grants[0].Chain)
	require.Len(t, e.host.requests, 1)
	assert.Empty(t, e.host.requests[0].URI)
	assert.Equal(t, callerDID, e.host.requests[0].Caller)
}

func TestExchangeMintsGrantsFromCoverage(t *testing.T) {
	e := newEnv(t)
	e.host.body = map[string]any{
		"vehicle": vehicleDID,
		"historical": map[string]any{
			"telemetry:read":   [][]any{{"2026-09-01T00:00:00Z", "2026-09-08T00:00:00Z"}},
			"location:precise": [][]any{{"2026-09-01T00:00:00Z", "2026-09-08T00:00:00Z"}},
			"events:read":      [][]any{{"2026-09-01T00:00:00Z", nil}},
		},
		"live":  []string{"command:unlock"},
		"chain": []string{grantURI, "at://did:dimo:avis/network.dimo.delegation/root"},
		"at":    e.now,
	}

	status, body := e.exchange(t, e.identity(t, callerDID), true, request)
	require.Equal(t, http.StatusOK, status, body)
	assert.Equal(t, "DPoP", body["token_type"])
	assert.EqualValues(t, 300, body["expires_in"], "a live ability makes it a 5 minute token")

	claims := e.parse(t, body["token"].(string))
	assert.Equal(t, callerDID, claims.Subject)
	require.NotNil(t, claims.Confirmation)
	assert.Equal(t, e.key.Thumbprint(), claims.Confirmation.JKT)
	// The host also answered for events:read, which nobody asked for; the
	// token carries only what was requested.
	require.Len(t, claims.Grants, 2)
	assert.Equal(t, []string{"location:precise", "telemetry:read"}, claims.Grants[0].Abilities)
	assert.Equal(t, []string{"command:unlock"}, claims.Grants[1].Abilities)
	assert.Nil(t, claims.Grants[1].Windows)
	_, held := claims.Holds(vehicleDID, "events:read")
	assert.False(t, held)
	for _, g := range claims.Grants {
		assert.Equal(t, vehicleDID, g.Subject)
		assert.Len(t, g.Chain, 2)
	}
	ws, ok := claims.Holds(vehicleDID, "telemetry:read")
	require.True(t, ok)
	assert.Len(t, ws, 1)

	// What the host was asked.
	require.Len(t, e.host.requests, 1)
	asked := e.host.requests[0]
	assert.Equal(t, grantURI, asked.URI)
	assert.Equal(t, callerDID, asked.Caller)
	assert.Equal(t, vehicleDID, asked.Vehicle)
	assert.Equal(t, []string{"telemetry:read", "location:precise", "command:unlock"}, asked.Abilities)
	assert.Empty(t, asked.ClientID)

	// Authenticated to the host as dauth's own DID.
	var self jwt.RegisteredClaims
	_, _, err := jwt.NewParser().ParseUnverified(e.host.auth[0][len("DPoP "):], &self)
	require.NoError(t, err)
	assert.Equal(t, "did:dimo:dauth", self.Subject)
	assert.Equal(t, jwt.ClaimStrings{e.hostSrv.URL}, self.Audience)
}

func TestExchangeHistoricalLifetime(t *testing.T) {
	e := newEnv(t)
	e.host.body = map[string]any{
		"vehicle":    vehicleDID,
		"historical": map[string]any{"telemetry:read": [][]any{{nil, nil}}},
		"chain":      []string{grantURI},
		"at":         e.now,
	}
	status, body := e.exchange(t, e.identity(t, callerDID), true, request)
	require.Equal(t, http.StatusOK, status, body)
	assert.EqualValues(t, 7200, body["expires_in"])
	claims := e.parse(t, body["token"].(string))
	require.Len(t, claims.Grants, 1)
	assert.Equal(t, tokenclaims.Windows{{}}, claims.Grants[0].Windows, "unbounded window, not absent")
}

func TestExchangeRefusals(t *testing.T) {
	e := newEnv(t)
	e.host.body = map[string]any{"vehicle": vehicleDID, "live": []string{"command:unlock"}, "chain": []string{grantURI}, "at": e.now}
	identity := e.identity(t, callerDID)

	t.Run("no identity token", func(t *testing.T) {
		status, body := e.exchange(t, "", true, request)
		assert.Equal(t, http.StatusUnauthorized, status, body)
	})

	t.Run("identity token from another issuer", func(t *testing.T) {
		otherKeys, _ := newKeySet(t)
		other := token.NewIssuer(token.Config{Keys: otherKeys, Issuer: signinIssuer, Audience: []string{"dimo"}, TTL: time.Hour})
		tok, _, err := other.Issue(token.Request{DID: callerDID, Audience: []string{exchangeURL}, Scopes: []string{"read"}, JKT: e.key.Thumbprint(), VM: "signing"})
		require.NoError(t, err)
		status, body := e.exchange(t, tok, true, request)
		assert.Equal(t, http.StatusUnauthorized, status, body)
	})

	t.Run("identity token for another audience", func(t *testing.T) {
		tok := e.issue(t, token.Request{DID: callerDID, Audience: []string{"https://orghost.test"}})
		status, body := e.exchange(t, tok, true, request)
		assert.Equal(t, http.StatusUnauthorized, status, body)
		tok = e.issue(t, token.Request{DID: callerDID})
		status, body = e.exchange(t, tok, true, request)
		assert.Equal(t, http.StatusUnauthorized, status, body, "the default audience is not the exchange")
	})

	t.Run("an identity token without the read scope", func(t *testing.T) {
		tok := e.issue(t, token.Request{DID: callerDID, Audience: []string{exchangeURL}, Scopes: []string{"write"}})
		status, body := e.exchange(t, tok, true, request)
		assert.Equal(t, http.StatusForbidden, status, body)
		assert.Equal(t, "insufficient_scope", body["error"])
	})

	t.Run("an identity token bound to another key", func(t *testing.T) {
		other, err := dpop.GenerateKey()
		require.NoError(t, err)
		tok := e.issue(t, token.Request{DID: callerDID, Audience: []string{exchangeURL}, JKT: other.Thumbprint()})
		status, body := e.exchange(t, tok, true, request)
		assert.Equal(t, http.StatusUnauthorized, status, body, "a copied identity token mints nothing without its key")
	})

	t.Run("an identity token under the Bearer scheme", func(t *testing.T) {
		raw, err := json.Marshal(request)
		require.NoError(t, err)
		req, err := http.NewRequest(http.MethodPost, e.ts.URL+"/exchange", bytes.NewReader(raw))
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+identity)
		p, err := e.key.Proof(http.MethodPost, "https://auth.test/exchange", identity, time.Now())
		require.NoError(t, err)
		req.Header.Set(dpop.HeaderName, p)
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	})

	t.Run("no DPoP proof", func(t *testing.T) {
		status, body := e.exchange(t, identity, false, request)
		assert.Equal(t, http.StatusBadRequest, status, body)
		assert.Equal(t, "invalid_dpop_proof", body["error"])
	})

	t.Run("bad request", func(t *testing.T) {
		status, body := e.exchange(t, identity, true, map[string]any{"grant": "nope", "vehicle": vehicleDID, "abilities": []string{"a"}})
		assert.Equal(t, http.StatusBadRequest, status, body)
		status, body = e.exchange(t, identity, true, map[string]any{"grant": grantURI, "vehicle": vehicleDID})
		assert.Equal(t, http.StatusBadRequest, status, body)
		status, body = e.exchange(t, identity, true, map[string]any{"grant": grantURI, "vehicle": vehicleDID, "abilities": []string{"a"}, "audience": []string{"evil"}})
		assert.Equal(t, http.StatusBadRequest, status, body)
	})

	t.Run("host refuses", func(t *testing.T) {
		e.host.status = http.StatusForbidden
		e.host.body = map[string]any{"error": "custody: somebody else is driving", "code": "exclusive_hold", "suspended": []string{"command:unlock"}}
		defer func() { e.host.status = http.StatusOK }()
		status, body := e.exchange(t, identity, true, request)
		assert.Equal(t, http.StatusForbidden, status, body)
		assert.Equal(t, "exclusive_hold", body["error"])
		assert.Equal(t, []any{"command:unlock"}, body["suspended"])
	})

	t.Run("host does not hold the delegation", func(t *testing.T) {
		e.host.status = http.StatusNotFound
		e.host.body = map[string]any{"error": "no such record", "code": "not_found"}
		defer func() { e.host.status = http.StatusOK }()
		status, body := e.exchange(t, identity, true, request)
		assert.Equal(t, http.StatusNotFound, status, body)
		assert.Equal(t, "not_found", body["error"])
	})

	t.Run("host cannot read the request", func(t *testing.T) {
		e.host.status = http.StatusBadRequest
		e.host.body = map[string]any{"error": "uri: not a record URI"}
		defer func() { e.host.status = http.StatusOK }()
		status, body := e.exchange(t, identity, true, request)
		assert.Equal(t, http.StatusBadRequest, status, body)
		assert.Equal(t, "invalid_request", body["error"])
	})

	t.Run("host answers for another vehicle", func(t *testing.T) {
		saved := e.host.body
		e.host.body = map[string]any{"vehicle": "did:dimo:other", "live": []string{"command:unlock"}, "chain": []string{grantURI}, "at": e.now}
		defer func() { e.host.body = saved }()
		status, body := e.exchange(t, identity, true, request)
		assert.Equal(t, http.StatusBadGateway, status, body)
	})

	t.Run("host limits this dauth", func(t *testing.T) {
		e.host.status, e.host.retryAfter = http.StatusTooManyRequests, "1000000000000"
		saved := e.host.body
		e.host.body = map[string]any{"error": "too many requests from this node", "code": "too_many_requests"}
		defer func() { e.host.status, e.host.body, e.host.retryAfter = http.StatusOK, saved, "" }()
		status, body := e.exchange(t, identity, true, request)
		assert.Equal(t, http.StatusServiceUnavailable, status, "retryable, and not a refusal: %v", body)
		assert.Equal(t, "server_error", body["error"])
		_, err := e.handler.Host.Authorize(t.Context(), AuthorizeRequest{Vehicle: vehicleDID})
		var busy *BusyError
		require.ErrorAs(t, err, &busy)
		assert.Equal(t, 60, busy.RetryAfter, "bounded")
		assert.ErrorIs(t, err, ErrOrgHost)
	})

	// Other requests take the host's memory just now.
	t.Run("host is busy", func(t *testing.T) {
		saved := e.host.body
		e.host.status, e.host.retryAfter, e.host.body = http.StatusServiceUnavailable, "3", map[string]any{"error": "busy, retry later", "code": "busy"}
		defer func() { e.host.status, e.host.body, e.host.retryAfter = http.StatusOK, saved, "" }()
		status, body := e.exchange(t, identity, true, request)
		assert.Equal(t, http.StatusServiceUnavailable, status, body)
		assert.Contains(t, body["error_description"], "busy")
		_, err := e.handler.Host.Authorize(t.Context(), AuthorizeRequest{Vehicle: vehicleDID})
		var busy *BusyError
		require.ErrorAs(t, err, &busy)
		assert.Equal(t, 3, busy.RetryAfter)
		e.host.body = map[string]any{"error": "no upstream"}
		status, body = e.exchange(t, identity, true, request)
		assert.Equal(t, http.StatusBadGateway, status, "any other 503 is an outage: %v", body)
	})

	// The node is not registered at the host: nothing about the caller, and the host
	// was reached.
	t.Run("host does not know this dauth", func(t *testing.T) {
		saved := e.host.body
		e.host.status, e.host.body = http.StatusUnauthorized, map[string]any{"error": "unauthenticated: unknown issuer", "code": "invalid_token"}
		defer func() { e.host.status, e.host.body = http.StatusOK, saved }()
		status, body := e.exchange(t, identity, true, request)
		assert.Equal(t, http.StatusBadGateway, status, "an outage, and not a refusal: %v", body)
		assert.Equal(t, "server_error", body["error"])
		assert.Contains(t, body["error_description"], "does not accept this node")
		_, err := e.handler.Host.Authorize(t.Context(), AuthorizeRequest{Vehicle: vehicleDID})
		assert.ErrorIs(t, err, ErrOrgHost)
		var refusal *Refusal
		assert.False(t, errors.As(err, &refusal))
	})

	t.Run("host down", func(t *testing.T) {
		e.host.status = http.StatusInternalServerError
		e.host.body = map[string]any{"error": "internal error"}
		defer func() { e.host.status = http.StatusOK }()
		status, body := e.exchange(t, identity, true, request)
		assert.Equal(t, http.StatusBadGateway, status, body)
	})
}

// failingDPoP refuses every proof with err.
type failingDPoP struct{ err error }

func (f failingDPoP) Verify(string, string, string, string) (string, error) { return "", f.err }

// A DPoP error that does not wrap dpop.ErrInvalid means the proof could not be
// checked (a full replay cache, once did-directory's ErrReplayCacheFull
// arrives), not that it is bad: 503 with Retry-After, and the host is not
// asked. An ErrInvalid failure is still 400 invalid_dpop_proof.
func TestExchangeUncheckableProofIs503(t *testing.T) {
	e := newEnv(t)
	identity := e.identity(t, callerDID)
	e.handler.DPoP = failingDPoP{err: errors.New("DPoP replay cache full")}

	raw, err := json.Marshal(request)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, e.ts.URL+"/exchange", bytes.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "DPoP "+identity)
	proof, err := e.key.Proof(http.MethodPost, exchangeURL, identity, time.Now())
	require.NoError(t, err)
	req.Header.Set(dpop.HeaderName, proof)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, body)
	assert.Equal(t, "1", resp.Header.Get("Retry-After"))
	assert.Equal(t, "server_error", body["error"])
	assert.Empty(t, e.host.requests, "the host is not asked when the proof could not be checked")

	e.handler.DPoP = failingDPoP{err: fmt.Errorf("%w: proof replayed", dpop.ErrInvalid)}
	status, out := e.exchange(t, identity, true, request)
	assert.Equal(t, http.StatusBadRequest, status, out)
	assert.Equal(t, "invalid_dpop_proof", out["error"])
	assert.Empty(t, e.host.requests)
}

func TestExchangeClientAssertion(t *testing.T) {
	e := newEnv(t)
	e.host.body = map[string]any{"vehicle": vehicleDID, "live": []string{"command:unlock"}, "chain": []string{grantURI}, "at": e.now}
	identity := e.identity(t, callerDID)
	fleetApp := e.newApp(t, "did:dimo:fleet-app")
	jkt := e.key.Thumbprint()
	with := func(assertion string) map[string]any {
		return map[string]any{"grant": grantURI, "vehicle": vehicleDID, "abilities": []string{"command:unlock"}, "client_assertion": assertion}
	}
	refused := func(t *testing.T, assertion string, status int) {
		t.Helper()
		got, resp := e.exchange(t, identity, true, with(assertion))
		assert.Equal(t, status, got, resp)
		assert.Equal(t, "invalid_client", resp["error"])
	}

	t.Run("the app's assertion names the client", func(t *testing.T) {
		status, resp := e.exchange(t, identity, true, with(fleetApp.assertion(t, jkt, nil)))
		require.Equal(t, http.StatusOK, status, resp)
		asked := e.host.requests[len(e.host.requests)-1]
		assert.Equal(t, fleetApp.did, asked.ClientID)
		assert.Equal(t, callerDID, asked.Caller)
	})

	t.Run("no assertion, no client", func(t *testing.T) {
		status, resp := e.exchange(t, identity, true, request)
		require.Equal(t, http.StatusOK, status, resp)
		assert.Empty(t, e.host.requests[len(e.host.requests)-1].ClientID)
	})

	t.Run("an assertion is used once", func(t *testing.T) {
		a := fleetApp.assertion(t, jkt, nil)
		status, resp := e.exchange(t, identity, true, with(a))
		require.Equal(t, http.StatusOK, status, resp)
		refused(t, a, http.StatusUnauthorized)
	})

	t.Run("an assertion made for another caller's key", func(t *testing.T) {
		other, err := dpop.GenerateKey()
		require.NoError(t, err)
		refused(t, fleetApp.assertion(t, other.Thumbprint(), nil), http.StatusUnauthorized)
		refused(t, fleetApp.assertion(t, jkt, map[string]any{"cnf": nil}), http.StatusUnauthorized)
	})

	t.Run("an assertion for somewhere else", func(t *testing.T) {
		refused(t, fleetApp.assertion(t, jkt, map[string]any{"aud": "https://orghost.test"}), http.StatusUnauthorized)
	})

	t.Run("an identity token is not an assertion", func(t *testing.T) {
		refused(t, e.issue(t, token.Request{DID: fleetApp.did, Audience: []string{exchangeURL}}), http.StatusUnauthorized)
	})

	t.Run("lifetimes", func(t *testing.T) {
		now := time.Now()
		refused(t, fleetApp.assertion(t, jkt, map[string]any{"exp": now.Add(time.Hour).Unix()}), http.StatusUnauthorized)
		refused(t, fleetApp.assertion(t, jkt, map[string]any{"iat": now.Add(-10 * time.Minute).Unix(), "exp": now.Add(-6 * time.Minute).Unix()}), http.StatusUnauthorized)
		refused(t, fleetApp.assertion(t, jkt, map[string]any{"jti": ""}), http.StatusUnauthorized)
	})

	t.Run("signed by a key the app's document does not list", func(t *testing.T) {
		impostor := &app{did: fleetApp.did}
		var err error
		impostor.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		refused(t, impostor.assertion(t, jkt, nil), http.StatusUnauthorized)
		refused(t, fleetApp.assertion(t, jkt, map[string]any{"iss": "did:dimo:other-app", "sub": "did:dimo:other-app"}), http.StatusUnauthorized)
	})

	t.Run("the caller cannot be its own app", func(t *testing.T) {
		caller := e.newApp(t, callerDID)
		refused(t, caller.assertion(t, jkt, nil), http.StatusBadRequest)
	})

	t.Run("the directory is down", func(t *testing.T) {
		e.keys.mu.Lock()
		e.keys.down = true
		e.keys.mu.Unlock()
		defer func() { e.keys.mu.Lock(); e.keys.down = false; e.keys.mu.Unlock() }()
		resp, body := e.exchangeResponse(t, identity, true, with(fleetApp.assertion(t, jkt, nil)))
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode, body)
		assert.Equal(t, "1", resp.Header.Get("Retry-After"), "the app's DID could not be resolved: retry shortly")
	})

	t.Run("the host refuses a client the allowlist does not name", func(t *testing.T) {
		e.host.status = http.StatusForbidden
		e.host.body = map[string]any{"error": "client not allowed", "code": "client_not_allowed"}
		defer func() { e.host.status = http.StatusOK }()
		status, resp := e.exchange(t, identity, true, with(fleetApp.assertion(t, jkt, nil)))
		assert.Equal(t, http.StatusForbidden, status, resp)
		assert.Equal(t, "client_not_allowed", resp["error"])
	})
}

func TestExchangeJWKS(t *testing.T) {
	e := newEnv(t)
	resp, err := http.Get(e.ts.URL + "/exchange/keys")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func eraPtr(n uint64) *uint64 { return &n }

func TestExchangeStampsEraOnEveryGrant(t *testing.T) {
	e := newEnv(t)
	e.host.body = map[string]any{
		"vehicle": vehicleDID,
		"historical": map[string]any{
			"telemetry:read":   [][]any{{"2026-09-01T00:00:00Z", "2026-09-08T00:00:00Z"}},
			"location:precise": [][]any{{"2026-09-10T00:00:00Z", nil}},
		},
		"live":  []string{"command:unlock"},
		"chain": []string{grantURI},
		"era":   eraPtr(2),
		"at":    e.now,
	}
	status, body := e.exchange(t, e.identity(t, callerDID), true, request)
	require.Equal(t, http.StatusOK, status, body)
	claims := e.parse(t, body["token"].(string))
	require.Len(t, claims.Grants, 3)
	for _, g := range claims.Grants {
		require.NotNil(t, g.Era, g.Abilities)
		assert.Equal(t, uint64(2), *g.Era, g.Abilities)
	}
}

// A delegation's event scope goes on every grant minted from it, so the data
// service reads only the events the delegation names.
func TestExchangeCarriesEventScope(t *testing.T) {
	e := newEnv(t)
	e.host.body = map[string]any{
		"vehicle": vehicleDID,
		"historical": map[string]any{
			"raw:read":       [][]any{{"2026-09-01T00:00:00Z", nil}},
			"documents:read": [][]any{{nil, "2026-09-01T00:00:00Z"}},
		},
		"chain":  []string{grantURI},
		"at":     e.now,
		"events": map[string]any{"types": []string{"dimo.attestation"}, "sources": []string{"did:web:relay.example"}, "ids": []string{"evt-1"}},
	}
	req := map[string]any{"grant": grantURI, "vehicle": vehicleDID, "abilities": []string{"raw:read", "documents:read"}}
	status, body := e.exchange(t, e.identity(t, callerDID), true, req)
	require.Equal(t, http.StatusOK, status, body)
	claims := e.parse(t, body["token"].(string))
	require.Len(t, claims.Grants, 2, "one grant per window set")
	want := &tokenclaims.EventScope{Types: []string{"dimo.attestation"}, Sources: []string{"did:web:relay.example"}, IDs: []string{"evt-1"}}
	for _, g := range claims.Grants {
		assert.Equal(t, want, g.Events, g.Abilities)
	}
	require.NoError(t, claims.Validate())
	_, ok := claims.Holds(vehicleDID, "raw:read")
	assert.False(t, ok, "a scoped token does not hold raw:read in full")
}

// Coverage with no scope mints grants with none, as before.
func TestExchangeWithoutEventScope(t *testing.T) {
	e := newEnv(t)
	e.host.body = map[string]any{
		"vehicle":    vehicleDID,
		"historical": map[string]any{"raw:read": [][]any{{nil, nil}}},
		"chain":      []string{grantURI},
		"at":         e.now,
	}
	req := map[string]any{"grant": grantURI, "vehicle": vehicleDID, "abilities": []string{"raw:read"}}
	status, body := e.exchange(t, e.identity(t, callerDID), true, req)
	require.Equal(t, http.StatusOK, status, body)
	claims := e.parse(t, body["token"].(string))
	require.Len(t, claims.Grants, 1)
	assert.Nil(t, claims.Grants[0].Events)
}

// A scope the token cannot carry faithfully is refused, never dropped: dropping
// it would mint the delegation as wider than it is.
func TestExchangeRefusesAnEventScopeItCannotCarry(t *testing.T) {
	cases := map[string]map[string]any{
		"beside an ability it cannot narrow": {
			"historical": map[string]any{"raw:read": [][]any{{nil, nil}}, "telemetry:read": [][]any{{nil, nil}}},
			"events":     map[string]any{"types": []string{"dimo.attestation"}},
		},
		"beside a live ability": {
			"historical": map[string]any{"raw:read": [][]any{{nil, nil}}},
			"live":       []string{"command:unlock"},
			"events":     map[string]any{"types": []string{"dimo.attestation"}},
		},
		"restricting nothing": {
			"historical": map[string]any{"raw:read": [][]any{{nil, nil}}},
			"events":     map[string]any{},
		},
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			body["vehicle"], body["chain"], body["at"] = vehicleDID, []string{grantURI}, e.now
			e.host.body = body
			req := map[string]any{"grant": grantURI, "vehicle": vehicleDID, "abilities": []string{"raw:read", "telemetry:read", "command:unlock"}}
			status, resp := e.exchange(t, e.identity(t, callerDID), true, req)
			assert.Equal(t, http.StatusBadGateway, status, resp)
			assert.Nil(t, resp["token"])
		})
	}
}

// dq decides what a missing era means, not dauth.
func TestExchangeWithoutEra(t *testing.T) {
	e := newEnv(t)
	e.host.body = map[string]any{
		"vehicle":    vehicleDID,
		"historical": map[string]any{"telemetry:read": [][]any{{nil, nil}}},
		"live":       []string{"command:unlock"},
		"chain":      []string{grantURI},
		"at":         e.now,
	}
	status, body := e.exchange(t, e.identity(t, callerDID), true, request)
	require.Equal(t, http.StatusOK, status, body)
	claims := e.parse(t, body["token"].(string))
	require.Len(t, claims.Grants, 2)
	for _, g := range claims.Grants {
		assert.Nil(t, g.Era, g.Abilities)
	}
}

func TestLiveTokenLastsFiveMinutes(t *testing.T) {
	e := newEnv(t)
	e.host.body = map[string]any{
		"vehicle":    vehicleDID,
		"historical": map[string]any{"telemetry:read": [][]any{{nil, nil}}},
		"live":       []string{"command:unlock"},
		"chain":      []string{grantURI},
		"era":        eraPtr(0),
		"at":         e.now,
	}
	lifetime := func(abilities ...string) int64 {
		req := map[string]any{"grant": grantURI, "vehicle": vehicleDID, "abilities": abilities}
		status, body := e.exchange(t, e.identity(t, callerDID), true, req)
		require.Equal(t, http.StatusOK, status, body)
		claims := e.parse(t, body["token"].(string))
		return claims.ExpiresAt.Unix() - claims.IssuedAt.Unix()
	}
	assert.EqualValues(t, 300, lifetime("telemetry:read", "command:unlock"))
	assert.EqualValues(t, 7200, lifetime("telemetry:read"))
}

func TestExchangeCountsLifetimes(t *testing.T) {
	e := newEnv(t)
	e.host.body = map[string]any{
		"vehicle":    vehicleDID,
		"historical": map[string]any{"telemetry:read": [][]any{{nil, nil}}},
		"live":       []string{"command:unlock"},
		"chain":      []string{grantURI},
		"at":         e.now,
	}
	live0 := testutil.ToFloat64(exchangeTokens.WithLabelValues("live"))
	history0 := testutil.ToFloat64(exchangeTokens.WithLabelValues("history"))
	for _, abilities := range [][]string{{"command:unlock"}, {"telemetry:read"}} {
		req := map[string]any{"grant": grantURI, "vehicle": vehicleDID, "abilities": abilities}
		status, body := e.exchange(t, e.identity(t, callerDID), true, req)
		require.Equal(t, http.StatusOK, status, body)
	}
	assert.Equal(t, 1.0, testutil.ToFloat64(exchangeTokens.WithLabelValues("live"))-live0)
	assert.Equal(t, 1.0, testutil.ToFloat64(exchangeTokens.WithLabelValues("history"))-history0)
}

const tagURI = "at://did:dimo:avis/network.dimo.org.tag/vans"

func TestExchangeForATag(t *testing.T) {
	e := newEnv(t)
	e.host.body = map[string]any{
		"tag": tagURI, "delegation": grantURI, "abilities": []string{"telemetry:read", "location:precise", "raw:read"},
		"chain": []string{grantURI}, "at": e.now, "vehicles": []any{},
	}
	identity := e.identity(t, callerDID)
	ask := map[string]any{"grant": grantURI, "tag": tagURI, "abilities": []string{"telemetry:read", "location:precise", "command:lock"}}
	status, body := e.exchange(t, identity, true, ask)
	require.Equal(t, http.StatusOK, status, body)
	assert.EqualValues(t, 7200, body["expires_in"])

	claims := e.parse(t, body["token"].(string))
	require.NoError(t, claims.Validate())
	assert.Equal(t, callerDID, claims.Subject)
	assert.Equal(t, []tokenclaims.Grant{{Tag: tagURI, Delegation: grantURI, Abilities: []string{"location:precise", "telemetry:read"}}}, claims.Grants,
		"one grant over the tag: what was asked for, of what the host gives, and no vehicle")
	assert.Empty(t, claims.Subjects())

	require.Len(t, e.host.requests, 1)
	sent := e.host.requests[0]
	assert.Equal(t, AuthorizeRequest{URI: grantURI, Caller: callerDID, Tag: tagURI, Abilities: []string{"telemetry:read", "location:precise", "command:lock"}}, sent)

	t.Run("the host answers for another tag", func(t *testing.T) {
		e.host.body = map[string]any{"tag": tagURI + "2", "abilities": []string{"telemetry:read"}, "at": e.now}
		status, body := e.exchange(t, identity, true, ask)
		assert.Equal(t, http.StatusBadGateway, status, body)
	})
	t.Run("the host gives only what nobody asked for, or what a tag token cannot carry", func(t *testing.T) {
		e.host.body = map[string]any{"tag": tagURI, "abilities": []string{"raw:read", "command:lock"}, "at": e.now}
		status, body := e.exchange(t, identity, true, ask)
		assert.Equal(t, http.StatusForbidden, status, body)
		assert.Equal(t, "not_covered", body["error"])
	})
	t.Run("the host refuses", func(t *testing.T) {
		e.host.status, e.host.body = http.StatusForbidden, map[string]any{"error": "delegation is revoked", "code": "revoked"}
		status, body := e.exchange(t, identity, true, ask)
		assert.Equal(t, http.StatusForbidden, status, body)
		assert.Equal(t, "revoked", body["error"])
		e.host.status, e.host.body = http.StatusNotFound, map[string]any{"error": "no such record", "code": "not_found"}
		status, body = e.exchange(t, identity, true, ask)
		assert.Equal(t, http.StatusNotFound, status, "a parked delegation is no record yet: %v", body)
	})
	t.Run("requests that are neither form", func(t *testing.T) {
		n := len(e.host.requests)
		for what, bad := range map[string]map[string]any{
			"a vehicle and a tag": {"grant": grantURI, "tag": tagURI, "vehicle": vehicleDID, "abilities": []string{"telemetry:read"}},
			"a tag and no grant":  {"tag": tagURI, "abilities": []string{"telemetry:read"}},
			"a tag that is none":  {"grant": grantURI, "tag": "vans", "abilities": []string{"telemetry:read"}},
			"neither":             {"grant": grantURI, "abilities": []string{"telemetry:read"}},
		} {
			status, body := e.exchange(t, identity, true, bad)
			assert.Equal(t, http.StatusBadRequest, status, "%s: %v", what, body)
		}
		assert.Len(t, e.host.requests, n, "none of them reaches the host")
	})
}

func TestExchangeForATagCarriesTheApp(t *testing.T) {
	e := newEnv(t)
	e.host.body = map[string]any{"tag": tagURI, "abilities": []string{"telemetry:read"}, "at": e.now}
	a := e.newApp(t, "did:dimo:fleetapp")
	status, body := e.exchange(t, e.identity(t, callerDID), true, map[string]any{
		"grant": grantURI, "tag": tagURI, "abilities": []string{"telemetry:read"}, "client_assertion": a.assertion(t, e.key.Thumbprint(), nil),
	})
	require.Equal(t, http.StatusOK, status, body)
	claims := e.parse(t, body["token"].(string))
	require.Len(t, claims.Grants, 1)
	assert.Equal(t, "did:dimo:fleetapp", claims.Grants[0].Client, "the data service passes it on with every vehicle it asks about")
	assert.Equal(t, "did:dimo:fleetapp", e.host.requests[0].ClientID)
}
