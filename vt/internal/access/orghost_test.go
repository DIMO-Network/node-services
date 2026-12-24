package access

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/DIMO-Network/node-services/did-directory/pkg/dpop"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newOrgHost points a client at handler, with a fixed identity token.
func newOrgHost(t *testing.T, handler http.HandlerFunc) *OrgHost {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	key, err := dpop.GenerateKey()
	require.NoError(t, err)
	return &OrgHost{
		BaseURL:  srv.URL,
		Identity: func(context.Context) (string, error) { return "identity-token", nil },
		Key:      key,
	}
}

func TestOrgHostAuthorizeAsksAsVTAndReadsTheCoverage(t *testing.T) {
	t.Parallel()
	from := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	granted := delegation.Coverage{
		Vehicle:    vehicle,
		Historical: map[string]delegation.Set{"telemetry:read": delegation.Span(&from, nil)},
		Chain:      []string{"at://did:dimo:org/dimo.delegation/1"},
	}

	var got authorizeRequest
	var verifier = dpop.NewVerifier()
	var hostURL string
	h := newOrgHost(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodPost, r.Method)
		assert.Equal(t, "/authorize", r.URL.Path)
		assert.Equal(t, "DPoP identity-token", r.Header.Get("Authorization"))
		// The proof is for this request and this token, from vt's key.
		_, err := verifier.Verify(r.Header.Get("DPoP"), r.Method, hostURL+"/authorize", "identity-token")
		assert.NoError(t, err)
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		// The host answers with the coverage plus when it evaluated and the
		// vehicle's control era, which vt does not read.
		body, _ := json.Marshal(struct {
			*delegation.Coverage
			At  time.Time `json:"at"`
			Era uint64    `json:"era"`
		}{&granted, time.Now(), 3})
		_, _ = w.Write(body)
	})
	hostURL = h.BaseURL

	cov, err := h.Authorize(context.Background(), owner, vehicle, []string{"telemetry:read"})
	require.NoError(t, err)
	assert.Equal(t, authorizeRequest{AnyGrant: true, Caller: owner, Vehicle: vehicle, Abilities: []string{"telemetry:read"}}, got)
	assert.True(t, cov.Historical["telemetry:read"].Contains(from.Add(time.Hour)))
	assert.False(t, cov.Historical["telemetry:read"].Contains(from.Add(-time.Hour)))
}

func TestOrgHostAuthorizeRefusal(t *testing.T) {
	t.Parallel()
	h := newOrgHost(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"no grant covers the vehicle","code":"not_covered"}`))
	})
	_, err := h.Authorize(context.Background(), owner, vehicle, []string{"telemetry:read"})
	var refusal *Refusal
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, "not_covered", refusal.Code)
	assert.NotErrorIs(t, err, ErrUnavailable)
}

func TestOrgHostAuthorizeNoAnswer(t *testing.T) {
	t.Parallel()
	for name, handler := range map[string]http.HandlerFunc{
		// The host refusing vt itself, which is not one of its issuers: no
		// code, and not something to hold against the webhook's owner.
		"vt is not an issuer": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"only a configured issuer may call /authorize"}`))
		},
		"vt's token refused": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"this needs a token with scope \"read\"","code":"insufficient_scope"}`))
		},
		"a proxy's page": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write(bytes.Repeat([]byte("<p>\n"), 1<<17))
		},
		"server error": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		},
		"unauthenticated": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		},
		"not a coverage": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`not json`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newOrgHost(t, handler)
			_, err := h.Authorize(context.Background(), owner, vehicle, []string{"telemetry:read"})
			require.ErrorIs(t, err, ErrUnavailable)
			require.ErrorIs(t, err, vtnats.ErrUpstream)
			assert.Less(t, len(err.Error()), 1500)
			var refusal *Refusal
			assert.False(t, errors.As(err, &refusal))
		})
	}
}

func TestOrgHostAuthorizeNoIdentityToken(t *testing.T) {
	t.Parallel()
	h := newOrgHost(t, func(http.ResponseWriter, *http.Request) {
		t.Error("the org host must not be asked without a token")
	})
	h.Identity = func(context.Context) (string, error) { return "", errors.New("dauth is down") }
	_, err := h.Authorize(context.Background(), owner, vehicle, []string{"telemetry:read"})
	require.ErrorIs(t, err, ErrUnavailable)
}

func TestNewOrgHost(t *testing.T) {
	t.Parallel()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	dir := t.TempDir()

	sec1, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)
	sec1File := filepath.Join(dir, "sec1.pem")
	require.NoError(t, os.WriteFile(sec1File, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1}), 0o600))

	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	require.NoError(t, err)
	pkcs8File := filepath.Join(dir, "pkcs8.pem")
	require.NoError(t, os.WriteFile(pkcs8File, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600))

	notPEM := filepath.Join(dir, "not.pem")
	require.NoError(t, os.WriteFile(notPEM, []byte("nothing"), 0o600))

	cfg := OrgHostConfig{OrgHostURL: "https://orghost.example/", DauthURL: "https://dauth.example", DID: "did:dimo:vt"}

	for _, file := range []string{sec1File, pkcs8File} {
		cfg.KeyFile = file
		h, err := NewOrgHost(cfg)
		require.NoError(t, err)
		assert.Equal(t, "https://orghost.example", h.BaseURL)
	}

	cfg.KeyFile = notPEM
	_, err = NewOrgHost(cfg)
	require.Error(t, err)

	cfg.KeyFile = filepath.Join(dir, "missing.pem")
	_, err = NewOrgHost(cfg)
	require.Error(t, err)

	cfg.KeyFile = sec1File
	cfg.DID = ""
	_, err = NewOrgHost(cfg)
	require.Error(t, err, "every setting is required")
}

// The org host limiting vt is neither a refusal nor a fire to drop: it is
// backpressure, through the Checker's memory of failures too, and the next
// answer counts once that has passed.
func TestOrgHostAuthorizeRateLimited(t *testing.T) {
	t.Parallel()
	var limited atomic.Bool
	limited.Store(true)
	h := newOrgHost(t, func(w http.ResponseWriter, _ *http.Request) {
		if limited.Load() {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"too many requests from this node","code":"too_many_requests"}`))
			return
		}
		_, _ = w.Write([]byte(`{"live":[],"historical":{"telemetry:read":[[null,null]]}}`))
	})
	c := NewChecker(h, Config{ErrorTTL: 50 * time.Millisecond})
	for range 2 {
		_, err := c.Check(context.Background(), owner, vehicle, []string{"telemetry:read"}, time.Now())
		require.ErrorIs(t, err, ErrUnavailable)
		require.ErrorIs(t, err, vtnats.ErrUpstream)
		var refusal *Refusal
		assert.False(t, errors.As(err, &refusal))
	}
	limited.Store(false)
	require.Eventually(t, func() bool {
		d, err := c.Check(context.Background(), owner, vehicle, []string{"telemetry:read"}, time.Now())
		return err == nil && d == Allowed
	}, 5*time.Second, 10*time.Millisecond)
}

// Other requests take the host's memory just now: as when it limits vt.
func TestOrgHostAuthorizeBusy(t *testing.T) {
	t.Parallel()
	h := newOrgHost(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "3")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"busy, retry later","code":"busy"}`))
	})
	_, err := h.Authorize(context.Background(), owner, vehicle, []string{"telemetry:read"})
	var busy *BusyError
	require.ErrorAs(t, err, &busy)
	assert.Equal(t, 3*time.Second, busy.RetryAfter)
}

// What may pass brings the message back; what would be answered the same again
// does not. Only the host's own refusal is held against the owner.
func TestOrgHostAuthorizeWhatIsRetried(t *testing.T) {
	t.Parallel()
	ask := func(h *OrgHost) error {
		_, err := h.Authorize(context.Background(), owner, vehicle, []string{"telemetry:read"})
		require.Error(t, err)
		return err
	}
	const coded = `{"error":"no","code":"not_covered"}`
	for _, tc := range []struct {
		status         int
		body           string
		retry, refusal bool
	}{
		{http.StatusForbidden, coded, false, true},
		{http.StatusForbidden, `{"error":"only a configured issuer may call /authorize"}`, true, false},
		{http.StatusNotFound, `{"error":"not found","code":"not_found"}`, false, false},
		{http.StatusBadRequest, `{"error":"vehicle must be a DID"}`, false, false},
		{http.StatusRequestEntityTooLarge, ``, false, false},
		{http.StatusUnauthorized, ``, true, false},
		{http.StatusUnauthorized, `{"error":"unauthenticated: unknown issuer","code":"invalid_token"}`, true, false},
		{http.StatusRequestTimeout, ``, true, false},
		{http.StatusTooManyRequests, coded, true, false},
		{http.StatusInternalServerError, ``, true, false},
		{http.StatusBadGateway, ``, true, false},
		{http.StatusServiceUnavailable, coded, true, false},
		{http.StatusOK, `not json`, true, false},
	} {
		err := ask(newOrgHost(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		var refusal *Refusal
		assert.Equal(t, tc.retry, errors.Is(err, vtnats.ErrUpstream), "%d %s", tc.status, tc.body)
		assert.Equal(t, tc.refusal, errors.As(err, &refusal), "%d %s", tc.status, tc.body)
		assert.Equal(t, !tc.refusal, errors.Is(err, ErrUnavailable), "%d %s", tc.status, tc.body)
	}

	gone := newOrgHost(t, func(http.ResponseWriter, *http.Request) {})
	gone.BaseURL = "http://127.0.0.1:1"
	assert.ErrorIs(t, ask(gone), vtnats.ErrUpstream, "connection refused")

	hang := make(chan struct{})
	slow := newOrgHost(t, func(http.ResponseWriter, *http.Request) { <-hang })
	slow.HTTP = &http.Client{Timeout: 50 * time.Millisecond}
	assert.ErrorIs(t, ask(slow), vtnats.ErrUpstream, "timeout")
	close(hang)

	signedOut := newOrgHost(t, func(http.ResponseWriter, *http.Request) {})
	signedOut.Identity = func(context.Context) (string, error) { return "", errors.New("dauth is down") }
	assert.ErrorIs(t, ask(signedOut), vtnats.ErrUpstream, "dauth down")
}
