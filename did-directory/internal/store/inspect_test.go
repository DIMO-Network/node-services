package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func inspect(t *testing.T, dsn string) *store.Inspector {
	t.Helper()
	in, err := store.Inspect(context.Background(), dsn)
	require.NoError(t, err)
	t.Cleanup(in.Close)
	return in
}

// A command sees a registry's database as it is at one moment, with the seq each
// receipt key signed up to.
func TestInspectorLook(t *testing.T) {
	ctx := context.Background()
	fx := storetest.New(t)
	k1 := fx.Postgres(t)
	write(t, k1, genesis(1))
	k2 := on2(t, fx, k1)
	apply(t, k1, addReceipt2(fx))
	last := write(t, k1, genesis(2)).Seq
	write(t, k2, genesis(3))
	retire := retireReceipt(fx, last)
	apply(t, k2, retire)
	write(t, k2, genesis(4))

	in := inspect(t, fx.DSN)
	v, err := in.Look(ctx, fx.Options())
	require.NoError(t, err)
	require.NoError(t, v.Unfit)
	assert.NoError(t, v.Gate)
	assert.Equal(t, int64(3), v.State.N())
	assert.Equal(t, headSeq(t, k1), v.Head)
	assert.Equal(t, map[int64]int64{1: last, 2: v.Head}, v.Signed)
	assert.Nil(t, v.Freeze)
	assert.WithinDuration(t, storeNow(t, k1), v.Clock, 5*time.Second)
	entries, err := k1.Entries(ctx)
	require.NoError(t, err)
	assert.Equal(t, entries, v.Entries)

	missing := *fx
	v, err = in.Look(ctx, with(fx.Options(), func(o *store.Options) {
		o.Required = append(o.Required, missing.Sign(did.KindSunset, value(time.Now()), nil, nil))
	}))
	require.NoError(t, err)
	assert.ErrorIs(t, v.Gate, store.ErrWriteGate)
}

// Under root keys that are not the registry's, or on another network, the entries
// say nothing, but what is stored and the freeze are still to be seen and set.
func TestInspectorWithStalePins(t *testing.T) {
	ctx := context.Background()
	fx := storetest.New(t)
	st := fx.Postgres(t)
	in := inspect(t, fx.DSN)
	require.NoError(t, in.SetFreeze(ctx, &store.Freeze{At: time.Now(), Reason: "a forged signature"}))
	stale := with(fx.Options(), func(o *store.Options) {
		root := newRoot(t)
		o.RootPins = []did.RootPin{{Key: root.DIDKey(), FromN: 1}}
	})
	v, err := in.Look(ctx, stale)
	require.NoError(t, err)
	assert.ErrorIs(t, v.Unfit, store.ErrEntriesUnfit)
	assert.Nil(t, v.State)
	assert.Len(t, v.Entries, 1)
	assert.Equal(t, int64(1), v.Head)
	assert.Equal(t, map[int64]int64{1: 1}, v.Signed)
	require.NotNil(t, v.Freeze)
	assert.Equal(t, "a forged signature", v.Freeze.Reason)

	_, err = st.AppendAfter(ctx, genesis(1))
	assert.ErrorIs(t, err, store.ErrClassicalFrozen)
	require.NoError(t, in.SetFreeze(ctx, nil))
	write(t, st, genesis(1))
}

// A freeze in a database that is no registry's would stop nothing, so nothing is
// set there and no table is made.
func TestInspectNeedsARegistrysDatabase(t *testing.T) {
	ctx := context.Background()
	fx := &storetest.Fixture{DSN: storetest.Schema(t)}
	for range 2 {
		_, err := store.Inspect(ctx, fx.DSN)
		assert.ErrorIs(t, err, store.ErrNoRegistry)
	}
	var tables int
	require.NoError(t, connect(t, fx).QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()`).Scan(&tables))
	assert.Zero(t, tables)
}
