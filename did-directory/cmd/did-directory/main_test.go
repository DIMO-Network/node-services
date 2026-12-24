package main

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func settings(fx *storetest.Fixture, entries ...did.SignedEntry) *config.Settings {
	return &config.Settings{RegistryNetwork: did.NetworkProd, RootPins: fx.Pins, ReceiptKey: fx.Receipt, RegistryEntries: entries}
}

// A registry in memory applies its entries itself, and is then ready.
func TestMemoryRegistryAppliesItsEntries(t *testing.T) {
	ctx := context.Background()
	fx := storetest.New(t)
	sunset := fx.Sign(did.KindSunset, storetest.Ptr(time.Now().UTC().Add(time.Hour).Format("2006-01-02T15:04:05Z")), nil, nil)
	st, err := openStore(ctx, settings(fx, fx.First, sunset), true, zerolog.Nop())
	require.NoError(t, err)
	assert.NoError(t, st.WriteReady(ctx))
	state, err := st.Registry(ctx)
	require.NoError(t, err)
	assert.Equal(t, sunset.Entry.Value, state.SunsetValue())

	_, err = openStore(ctx, settings(fx, sunset), true, zerolog.Nop())
	assert.ErrorIs(t, err, did.ErrRegistryEntry, "a list that no log can hold")

	mirror := settings(fx, fx.First)
	mirror.UpstreamURL, mirror.ReceiptKey = "http://directory.example", nil
	st, err = openStore(ctx, mirror, true, zerolog.Nop())
	require.NoError(t, err)
	seq, err := st.HeadSeq(ctx)
	require.NoError(t, err)
	assert.Zero(t, seq, "a mirror's entries come from the registry")
}

// On a database the entries are applied apart from the pods. A pod only waits
// for them.
func TestDatabaseRegistryWaitsForItsEntries(t *testing.T) {
	ctx := context.Background()
	fx := storetest.New(t)
	cfg := settings(fx, fx.First)
	cfg.DatabaseURL = storetest.Schema(t)
	st, err := openStore(ctx, cfg, false, zerolog.Nop())
	require.NoError(t, err)
	defer func() { _ = st.Close() }()
	assert.ErrorIs(t, st.WriteReady(ctx), store.ErrWriteGate)
	seq, err := st.HeadSeq(ctx)
	require.NoError(t, err)
	assert.Zero(t, seq)
	_, err = st.ApplyEntry(ctx, fx.First, false)
	require.NoError(t, err)
	assert.NoError(t, st.WriteReady(ctx))
}

func TestOpenStoreRefusals(t *testing.T) {
	fx := storetest.New(t)
	_, err := openStore(context.Background(), settings(fx), false, zerolog.Nop())
	assert.ErrorContains(t, err, "ALLOW_MEMORY_STORE")
	noKey := settings(fx)
	noKey.ReceiptKey = nil
	_, err = openStore(context.Background(), noKey, true, zerolog.Nop())
	assert.ErrorContains(t, err, "RECEIPT_KEY_SEED_FILE")
}
