package orghost

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpsServer_Metrics(t *testing.T) {
	g := prometheus.NewRegistry()
	require.NoError(t, NewIssuerRegistry(store.NewMemoryStore(), zerolog.Nop(), RegistryReloadInterval).RegisterMetrics(g))
	ops := NewOpsServer("127.0.0.1:0", g)
	assert.Equal(t, "127.0.0.1:0", ops.Addr)
	srv := httptest.NewServer(ops.Handler)
	defer srv.Close()
	get := func(path string) (int, string) {
		resp, err := http.Get(srv.URL + path)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, string(body)
	}
	status, body := get("/metrics")
	assert.Equal(t, http.StatusOK, status)
	assert.Contains(t, body, "orghost_issuer_registry_reload_failures_total 0")
	assert.Contains(t, body, "orghost_issuer_registry_snapshot_age_seconds -1")
	status, _ = get("/admin/issuers")
	assert.Equal(t, http.StatusNotFound, status, "nothing but metrics here")

	h := newRegistryHost(t, nil)
	// Fiber's /me group also matches the paths /me begins, so the public app
	// answers 401 here and 404 to a caller who is signed in.
	status, body = h.raw(http.MethodGet, "/metrics", "", "")
	assert.Equal(t, http.StatusUnauthorized, status, "no metrics on the public app")
	assert.NotContains(t, body, "orghost_")
	status, body = h.raw(http.MethodGet, "/metrics", h.issuer.identity(t, dimoDID), "")
	assert.Equal(t, http.StatusNotFound, status, body)
}

// probedStore is a store whose database answers as a test says.
type probedStore struct {
	store.Store
	busy  bool
	ping  func(context.Context) error
	pings int
}

func (p *probedStore) Busy() bool { return p.busy }
func (p *probedStore) Ping(ctx context.Context) error {
	p.pings++
	return p.ping(ctx)
}

// A database outage takes the host out of service and must not restart it: a
// new process could not start without the database either.
func TestPing_IgnoresTheStore(t *testing.T) {
	h := newHost(t, &probedStore{Store: store.NewMemoryStore(), ping: func(context.Context) error { return errors.New("db down") }})
	status, body := h.raw(http.MethodGet, "/health", "", "")
	require.Equal(t, http.StatusServiceUnavailable, status, body)
	status, body = h.raw(http.MethodGet, "/ping", "", "")
	assert.Equal(t, http.StatusOK, status)
	assert.JSONEq(t, `{"status":"ok"}`, body)
}

// An outside check on /health sees a database that is down, the likeliest way
// for this host to be out.
func TestHealth_Store(t *testing.T) {
	down := func(context.Context) error { return errors.New("db down") }
	hang := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	health := func(st store.Store) (int, string) {
		h := newHost(t, st)
		return h.raw(http.MethodGet, "/health", "", "")
	}
	status, body := health(store.NewMemoryStore())
	assert.Equal(t, http.StatusOK, status)
	assert.JSONEq(t, `{"status":"ok"}`, body)

	for name, ping := range map[string]func(context.Context) error{"down": down, "hangs": hang} {
		st := &probedStore{Store: store.NewMemoryStore(), ping: ping}
		status, body = health(st)
		assert.Equal(t, http.StatusServiceUnavailable, status, name)
		assert.NotContains(t, body, "db down", "the cause is for the log")

		// Every connection working is a database that answers, and a ping
		// would only queue behind them.
		st.busy, st.pings = true, 0
		status, body = health(st)
		assert.Equal(t, http.StatusOK, status, name)
		assert.JSONEq(t, `{"status":"ok"}`, body)
		assert.Zero(t, st.pings)
	}
}
