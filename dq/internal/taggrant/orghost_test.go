package taggrant

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DIMO-Network/node-services/dauth/pkg/tokenclaims"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const identityToken = "dq-identity-token"

// seen is one request the fake org host received.
type seen struct {
	method, path  string
	authorization string
	proof         string
	contentType   string
	body          map[string]any
}

// fakeOrgHost serves POST /authorize on 127.0.0.1 with a fixed answer and
// records what it was sent.
func fakeOrgHost(t *testing.T, status int, answer string, headers map[string]string) (*OrgHost, *[]seen) {
	t.Helper()
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		got = append(got, seen{
			method: r.Method, path: r.URL.Path, authorization: r.Header.Get("Authorization"),
			proof: r.Header.Get("DPoP"), contentType: r.Header.Get("Content-Type"), body: body,
		})
		for k, v := range headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	require.True(t, strings.HasPrefix(srv.URL, "http://127.0.0.1:"), "the fake host must be local")
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	host := &OrgHost{
		BaseURL:  srv.URL,
		Identity: func(context.Context) (string, error) { return identityToken, nil },
		Key:      key,
		HTTP:     srv.Client(),
	}
	return host, &got
}

func TestOrgHostVehicleRequest(t *testing.T) {
	answer := `{"vehicle":"did:dimo:carIn",
		"historical":{"telemetry:read":[["2026-01-02T00:00:00Z",null]],"location:precise":[["2026-01-02T00:00:00Z","2026-06-01T00:00:00Z"]]},
		"live":["command:unlock"],"chain":["at://a/b/c","at://a/b/root"],
		"events":{"types":["dimo.attestation"]},"at":"2026-12-01T00:00:00Z","era":0}`
	host, got := fakeOrgHost(t, http.StatusOK, answer, nil)

	cov, err := host.Vehicle(context.Background(), VehicleRequest{
		Delegation: delegation, Caller: caller, Client: app, Vehicle: carIn,
		Abilities: []string{tokenclaims.AbilityTelemetryRead, tokenclaims.AbilityLocationPrecise},
	})
	require.NoError(t, err)
	assert.Equal(t, &Coverage{
		Vehicle: carIn,
		Historical: map[string]tokenclaims.Windows{
			tokenclaims.AbilityTelemetryRead:   sinceJoin,
			tokenclaims.AbilityLocationPrecise: untilLeft,
		},
		Live:   []string{"command:unlock"},
		Chain:  []string{"at://a/b/c", "at://a/b/root"},
		Events: &tokenclaims.EventScope{Types: []string{"dimo.attestation"}},
		Era:    era(0),
	}, cov)

	require.Len(t, *got, 1)
	req := (*got)[0]
	assert.Equal(t, http.MethodPost, req.method)
	assert.Equal(t, "/authorize", req.path)
	assert.Equal(t, "application/json", req.contentType)
	assert.Equal(t, "DPoP "+identityToken, req.authorization)
	assert.Equal(t, map[string]any{
		"uri": delegation, "caller": caller, "clientId": app, "vehicle": carIn,
		"abilities": []any{tokenclaims.AbilityTelemetryRead, tokenclaims.AbilityLocationPrecise},
	}, req.body)

	// The proof is for this request and this token, from the key the token is
	// bound to.
	jkt, err := dpop.NewVerifier().Verify(req.proof, http.MethodPost, host.BaseURL+"/authorize", identityToken)
	require.NoError(t, err)
	assert.Equal(t, host.Key.Thumbprint(), jkt)
}

func TestOrgHostVehicleRequestWithoutClient(t *testing.T) {
	host, got := fakeOrgHost(t, http.StatusOK, `{"vehicle":"did:dimo:carIn","chain":[]}`, nil)
	cov, err := host.Vehicle(context.Background(), VehicleRequest{
		Delegation: delegation, Caller: caller, Vehicle: carIn, Abilities: []string{tokenclaims.AbilityTelemetryRead},
	})
	require.NoError(t, err)
	assert.Nil(t, cov.Era, "no era is not era 0")
	assert.Empty(t, cov.Historical)
	require.Len(t, *got, 1)
	assert.NotContains(t, (*got)[0].body, "clientId")
	assert.NotContains(t, (*got)[0].body, "tag")
	assert.NotContains(t, (*got)[0].body, "limit")
}

func TestOrgHostTagRequest(t *testing.T) {
	answer := `{"tag":"` + tagWest + `","delegation":"` + delegation + `","abilities":["telemetry:read"],
		"chain":["at://a/b/c"],"at":"2026-12-01T00:00:00Z",
		"vehicles":[
			{"vehicle":"did:dimo:carIn","historical":{"telemetry:read":[["2026-01-02T00:00:00Z",null]]},"chain":["at://a/b/c"],"era":2},
			{"vehicle":"did:dimo:carLeft","historical":{"telemetry:read":[["2026-01-02T00:00:00Z","2026-06-01T00:00:00Z"]]},"chain":["at://a/b/c"]}
		],
		"next":"did:dimo:carLeft","unread":["did:dimo:carBig"]}`
	host, got := fakeOrgHost(t, http.StatusOK, answer, nil)

	page, err := host.Tag(context.Background(), TagRequest{
		Delegation: delegation, Caller: caller, Client: app, Tag: tagWest,
		Abilities: []string{tokenclaims.AbilityTelemetryRead}, After: "did:dimo:carA", Limit: 100,
	})
	require.NoError(t, err)
	assert.Equal(t, &TagPage{
		Tag: tagWest, Delegation: delegation, Abilities: []string{tokenclaims.AbilityTelemetryRead},
		Vehicles: []Coverage{
			{Vehicle: carIn, Historical: map[string]tokenclaims.Windows{tokenclaims.AbilityTelemetryRead: sinceJoin}, Chain: []string{"at://a/b/c"}, Era: era(2)},
			{Vehicle: carLeft, Historical: map[string]tokenclaims.Windows{tokenclaims.AbilityTelemetryRead: untilLeft}, Chain: []string{"at://a/b/c"}},
		},
		Next: carLeft, Unread: []string{"did:dimo:carBig"},
	}, page)

	require.Len(t, *got, 1)
	req := (*got)[0]
	assert.Equal(t, "DPoP "+identityToken, req.authorization)
	assert.Equal(t, map[string]any{
		"uri": delegation, "caller": caller, "clientId": app, "tag": tagWest,
		"abilities": []any{tokenclaims.AbilityTelemetryRead}, "after": "did:dimo:carA", "limit": float64(100),
	}, req.body)
	_, err = dpop.NewVerifier().Verify(req.proof, http.MethodPost, host.BaseURL+"/authorize", identityToken)
	require.NoError(t, err)
}

// What the host says no with, and what is no answer at all.
func TestOrgHostAnswers(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		headers map[string]string
		// refusal is the code of the *Refusal expected; empty means the error
		// must wrap ErrUnavailable.
		refusal string
		message string
	}{
		{name: "not covered", status: 403, body: `{"error":"the delegation does not cover the vehicle","code":"not_covered"}`, refusal: "not_covered", message: "the delegation does not cover the vehicle"},
		{name: "revoked", status: 403, body: `{"error":"revoked","code":"revoked"}`, refusal: "revoked", message: "revoked"},
		{name: "not valid", status: 403, body: `{"error":"expired","code":"not_valid"}`, refusal: "not_valid", message: "expired"},
		{name: "caller not the recipient", status: 403, body: `{"error":"no","code":"unauthorized"}`, refusal: "unauthorized", message: "no"},
		{name: "client not allowed", status: 403, body: `{"error":"no","code":"client_not_allowed"}`, refusal: "client_not_allowed", message: "no"},
		{name: "delegation not found", status: 404, body: `{"error":"no such record","code":"not_found"}`, refusal: "not_found", message: "no such record"},
		{name: "a question the host cannot read", status: 400, body: `{"error":"vehicle must be a DID"}`, refusal: "invalid_request", message: "vehicle must be a DID"},

		{name: "dq is no issuer of the host", status: 403, body: `{"error":"only a configured issuer may call /authorize"}`},
		{name: "dq's token lacks the issuer scope", status: 403, body: `{"error":"no","code":"issuer_scope"}`},
		{name: "dq's token lacks a scope", status: 403, body: `{"error":"no","code":"insufficient_scope"}`},
		{name: "a 403 that is not the host's", status: 403, body: `<html>Forbidden</html>`},
		{name: "a 404 that is not the host's", status: 404, body: `404 page not found`},
		{name: "dq's token is not accepted", status: 401, body: `{"error":"invalid token"}`},
		{name: "the host failed", status: 500, body: `{"error":"internal error"}`},
		{name: "a gateway in front of the host", status: 502, body: `bad gateway`},
		{name: "the host is down", status: 503, body: `unavailable`},
		{name: "the host is busy", status: 503, body: `{"error":"busy","code":"busy"}`, headers: map[string]string{"Retry-After": "2"}},
		{name: "dq is over its rate", status: 429, body: `{"error":"slow down"}`, headers: map[string]string{"Retry-After": "1"}},
		{name: "an answer that does not parse", status: 200, body: `{"vehicle":`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, _ := fakeOrgHost(t, tt.status, tt.body, tt.headers)
			_, vErr := host.Vehicle(context.Background(), VehicleRequest{Delegation: delegation, Caller: caller, Vehicle: carIn, Abilities: []string{"telemetry:read"}})
			_, tErr := host.Tag(context.Background(), TagRequest{Delegation: delegation, Caller: caller, Tag: tagWest, Abilities: []string{"telemetry:read"}, Limit: 10})
			for _, err := range []error{vErr, tErr} {
				require.Error(t, err)
				refusal, refused := errors.AsType[*Refusal](err)
				if tt.refusal == "" {
					require.ErrorIs(t, err, ErrUnavailable)
					assert.False(t, refused, "no answer is not a refusal of the caller")
					continue
				}
				require.True(t, refused, "got %v", err)
				assert.NotErrorIs(t, err, ErrUnavailable)
				assert.Equal(t, tt.refusal, refusal.Code)
				assert.Equal(t, tt.message, refusal.Message)
				assert.Equal(t, tt.status, refusal.Status)
			}
		})
	}
}

func TestOrgHostNoAnswer(t *testing.T) {
	req := VehicleRequest{Delegation: delegation, Caller: caller, Vehicle: carIn, Abilities: []string{"telemetry:read"}}

	t.Run("the host is unreachable", func(t *testing.T) {
		host, _ := fakeOrgHost(t, http.StatusOK, `{}`, nil)
		// A local port nothing listens on: the server is closed first.
		srv := httptest.NewServer(http.NotFoundHandler())
		host.BaseURL = srv.URL
		srv.Close()
		_, err := host.Vehicle(context.Background(), req)
		require.ErrorIs(t, err, ErrUnavailable)
	})
	t.Run("dq cannot sign in", func(t *testing.T) {
		host, got := fakeOrgHost(t, http.StatusOK, `{}`, nil)
		host.Identity = func(context.Context) (string, error) { return "", errors.New("dauth is down") }
		_, err := host.Vehicle(context.Background(), req)
		require.ErrorIs(t, err, ErrUnavailable)
		assert.ErrorContains(t, err, "dauth is down")
		assert.Empty(t, *got, "nothing is sent without a token")
	})
	t.Run("the caller gave up", func(t *testing.T) {
		host, _ := fakeOrgHost(t, http.StatusOK, `{}`, nil)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := host.Vehicle(ctx, req)
		require.ErrorIs(t, err, ErrUnavailable)
	})
}

func TestNewOrgHost(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	dir := t.TempDir()
	write := func(name, blockType string, der []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600))
		return path
	}
	sec1, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaDER, err := x509.MarshalPKCS8PrivateKey(rsaKey)
	require.NoError(t, err)
	notPEM := filepath.Join(dir, "plain")
	require.NoError(t, os.WriteFile(notPEM, []byte("not a key"), 0o600))

	// Neither URL is ever dialled: building the client sends nothing.
	full := OrgHostConfig{OrgHostURL: "http://127.0.0.1:1/", DauthURL: "http://127.0.0.1:1", DID: "did:web:dq.example"}

	for _, tt := range []struct{ name, file string }{
		{"SEC 1", write("sec1.pem", "EC PRIVATE KEY", sec1)},
		{"PKCS #8", write("pkcs8.pem", "PRIVATE KEY", pkcs8)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := full
			cfg.KeyFile = tt.file
			host, err := NewOrgHost(cfg)
			require.NoError(t, err)
			assert.Equal(t, "http://127.0.0.1:1", host.BaseURL, "without the trailing slash")
			want, err := dpop.NewKey(priv)
			require.NoError(t, err)
			assert.Equal(t, want.Thumbprint(), host.Key.Thumbprint())
		})
	}

	bad := []struct {
		name string
		cfg  OrgHostConfig
	}{
		{"no org host", OrgHostConfig{DauthURL: full.DauthURL, DID: full.DID, KeyFile: "x"}},
		{"no dauth", OrgHostConfig{OrgHostURL: full.OrgHostURL, DID: full.DID, KeyFile: "x"}},
		{"no DID", OrgHostConfig{OrgHostURL: full.OrgHostURL, DauthURL: full.DauthURL, KeyFile: "x"}},
		{"no key file", full},
		{"a key file that is missing", withKey(full, filepath.Join(dir, "absent.pem"))},
		{"a key file that is no PEM", withKey(full, notPEM)},
		{"an RSA key", withKey(full, write("rsa.pem", "PRIVATE KEY", rsaDER))},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewOrgHost(tt.cfg)
			require.Error(t, err)
		})
	}
}

func withKey(cfg OrgHostConfig, file string) OrgHostConfig {
	cfg.KeyFile = file
	return cfg
}
