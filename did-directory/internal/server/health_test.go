package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

type pingStore struct {
	store.Store
	err error
}

func (p pingStore) Ping(context.Context) error { return p.err }

func TestHealthFailsWhenStoreDown(t *testing.T) {
	cfg := &config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 100}

	down := New(cfg, pingStore{Store: storetest.Memory(t), err: errors.New("db down")}, zerolog.Nop())
	resp, err := down.Test(httptest.NewRequest("GET", "/health", nil))
	require.NoError(t, err)
	require.Equal(t, 503, resp.StatusCode)

	// Liveness must not depend on the store.
	resp, err = down.Test(httptest.NewRequest("GET", "/ping", nil))
	require.NoError(t, err)
	require.Equal(t, 200, resp.StatusCode)

	up := New(cfg, pingStore{Store: storetest.Memory(t)}, zerolog.Nop())
	resp, err = up.Test(httptest.NewRequest("GET", "/health", nil))
	require.NoError(t, err)
	require.Equal(t, 200, resp.StatusCode)
}

// A client that builds a genesis reads the network from /health.
func TestHealthNamesTheNetwork(t *testing.T) {
	app := New(&config.Settings{RegistryNetwork: "const1", ExportPageSize: 100}, storetest.Memory(t), zerolog.Nop())
	resp, err := app.Test(httptest.NewRequest("GET", "/health", nil))
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	require.Equal(t, "const1", out["network"])
}

type busyStore struct {
	store.Store
	busy bool
	err  error
}

func (b busyStore) Busy() bool                 { return b.busy }
func (b busyStore) Ping(context.Context) error { return b.err }

func TestHealthReadyWhenPoolSaturated(t *testing.T) {
	cfg := &config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 100}

	// Every connection busy: a Ping would fail or queue, but busy proves the DB is up.
	app := New(cfg, busyStore{Store: storetest.Memory(t), busy: true, err: errors.New("pool exhausted")}, zerolog.Nop())
	resp, err := app.Test(httptest.NewRequest("GET", "/health", nil))
	require.NoError(t, err)
	require.Equal(t, 200, resp.StatusCode)

	// Not saturated: the ping decides.
	app = New(cfg, busyStore{Store: storetest.Memory(t), err: errors.New("db down")}, zerolog.Nop())
	resp, err = app.Test(httptest.NewRequest("GET", "/health", nil))
	require.NoError(t, err)
	require.Equal(t, 503, resp.StatusCode)
}

// hangStore's Ping blocks until the probe's context expires, as a stuck DB does.
type hangStore struct {
	store.Store
	busy bool
}

func (h hangStore) Busy() bool { return h.busy }
func (h hangStore) Ping(ctx context.Context) error {
	<-ctx.Done()
	return ctx.Err()
}

func TestHealthStuckSaturatedPoolFailsOnPing(t *testing.T) {
	cfg := &config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 100}
	// Saturated with a flat AcquireCount: Busy is false, so Ping runs and times out.
	app := New(cfg, hangStore{Store: storetest.Memory(t)}, zerolog.Nop())
	resp, err := app.Test(httptest.NewRequest("GET", "/health", nil), 5000)
	require.NoError(t, err)
	require.Equal(t, 503, resp.StatusCode)

	// Saturated and cycling: ready without touching Ping.
	app = New(cfg, hangStore{Store: storetest.Memory(t), busy: true}, zerolog.Nop())
	resp, err = app.Test(httptest.NewRequest("GET", "/health", nil))
	require.NoError(t, err)
	require.Equal(t, 200, resp.StatusCode)
}

// Readiness reports the head seq, so a writer can compare it with the seq
// its submit returned.
func TestHealthReportsHeadSeq(t *testing.T) {
	cfg := &config.Settings{RegistryNetwork: did.NetworkProd, ExportPageSize: 100}
	st := storetest.Memory(t)
	_, err := st.AppendAfter(context.Background(), store.AppendRequest{DID: "did:dimo:aaaaaaaaaaaaaaaaaaaaaaaa", CID: "cid",
		Op: &did.Operation{Type: did.OpTypeCreate, Alg: didkey.AlgES256, Sig: "AAAA"}, Class: did.SignerClassical})
	require.NoError(t, err)

	resp, err := New(cfg, st, zerolog.Nop()).Test(httptest.NewRequest("GET", "/health", nil))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, 200, resp.StatusCode)
	var out struct {
		Status string `json:"status"`
		Seq    int64  `json:"seq"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	require.Equal(t, "ok", out.Status)
	require.Equal(t, int64(2), out.Seq, "after registry entry 1")
}
