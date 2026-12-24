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

// The on-call stop: every process on the store refuses classical signatures from
// the next write on, and no other. The log does not show it.
func TestFreeze(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		other := fx.Reopen(t, st, fx.Options())
		frozen := func(want *store.Freeze) {
			t.Helper()
			for _, s := range []store.Store{st, other} {
				got, err := s.Freeze(ctx)
				require.NoError(t, err)
				assert.Equal(t, want, got)
				assert.NoError(t, s.WriteReady(ctx), "the pod stays in service, for post-quantum writes")
			}
		}
		frozen(nil)
		require.NoError(t, st.SetFreeze(ctx, nil), "lifting nothing")
		write(t, other, genesis(1))

		at := time.Date(2029, 7, 1, 1, 2, 3, 4567, time.FixedZone("", 3600))
		require.NoError(t, st.SetFreeze(ctx, &store.Freeze{At: at, Reason: "a forged signature"}))
		frozen(&store.Freeze{At: at.UTC().Truncate(time.Microsecond), Reason: "a forged signature"})
		before := headSeq(t, st)
		committed := genesis(2)
		committed.Op.PQCommits = []string{"zQm"}
		for _, s := range []store.Store{st, other} {
			for _, req := range []store.AppendRequest{genesis(2), committed, request(genesis(1).DID, genesis(1).CID, "x", classical())} {
				_, err := s.AppendAfter(ctx, req)
				assert.ErrorIs(t, err, store.ErrClassicalFrozen)
			}
		}
		assert.Equal(t, before, headSeq(t, st))

		// Post-quantum keys, reveals and the root keys go on: the sunset that
		// ends the emergency is an entry.
		write(t, other, request("did:dimo:ctrl", "", "ctrl1", locked(fx)))
		apply(t, st, fx.Sign(did.KindSunset, value(storeNow(t, st)), nil, nil))
		write(t, other, reveal(fx, "did:dimo:car", "", "car1", "did:dimo:ctrl", "ctrl1"))
		assert.Len(t, wholeLog(t, st), 5, "nothing about the freeze")

		require.NoError(t, other.SetFreeze(ctx, &store.Freeze{At: at, Reason: "again"}))
		frozen(&store.Freeze{At: at.UTC().Truncate(time.Microsecond), Reason: "again"})
		require.NoError(t, other.SetFreeze(ctx, nil))
		frozen(nil)
		_, err := st.AppendAfter(ctx, genesis(3))
		assert.ErrorIs(t, err, did.ErrClassicalAfterSunset, "the sunset holds the line now")
		fx.Verify(t, wholeLog(t, st))
	})
}

// Once SetFreeze has returned, no classical write lands: it waits for one that
// is under way.
func TestFreezeWaitsForTheWriteUnderWay(t *testing.T) {
	ctx := context.Background()
	freeze := &store.Freeze{At: time.Now(), Reason: "now"}
	keys := storetest.New(t)
	setting := turn{keys.Options(), func(st store.Store) error { return st.SetFreeze(ctx, freeze) }}
	appending := func(i int) turn {
		return turn{keys.Options(), func(st store.Store) error { return errOf(st.AppendAfter(ctx, genesis(i))) }}
	}
	fx := storetest.New(t)
	st := fx.Postgres(t)
	errs := inTurn(t, fx, appending(1), setting, appending(2))
	require.NoError(t, errs[0])
	require.NoError(t, errs[1])
	assert.ErrorIs(t, errs[2], store.ErrClassicalFrozen, "it began before the freeze, and was stored after")
	assert.Equal(t, int64(2), headSeq(t, st))

	// The table holds one freeze at most.
	_, err := connect(t, fx).Exec(ctx, `INSERT INTO registry_freeze (id, at, reason) VALUES (FALSE, now(), 'a second one')`)
	assert.Error(t, err)
}

// A registry writes only while its store holds every entry of its chart and has
// reached the end of every pinned window. Until then the pod is not ready, and
// neither is one whose chart lists nothing.
func TestWriteGate(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		open := func(change func(*store.Options)) store.Store {
			t.Helper()
			return fx.Reopen(t, st, with(fx.Options(), change))
		}
		writes := 100
		gate := func(s store.Store, closed bool) {
			t.Helper()
			before := headSeq(t, s)
			writes++
			_, err := s.AppendAfter(ctx, genesis(writes))
			if closed {
				assert.ErrorIs(t, err, store.ErrWriteGate)
				assert.ErrorIs(t, s.WriteReady(ctx), store.ErrWriteGate)
				assert.Equal(t, before, headSeq(t, s))
				return
			}
			assert.NotErrorIs(t, err, store.ErrWriteGate)
			assert.NoError(t, s.WriteReady(ctx))
		}

		fork := *fx
		sunset := fx.Sign(did.KindSunset, value(time.Now().Add(-time.Hour)), nil, nil)
		other := fork.Sign(did.KindSunset, value(time.Now().Add(time.Hour)), nil, nil)
		listed := open(func(o *store.Options) { o.Required = []did.SignedEntry{fx.First, sunset} })
		wrong := open(func(o *store.Options) { o.Required = []did.SignedEntry{fx.First, other} })
		pinned := open(func(o *store.Options) {
			o.RootPins = []did.RootPin{{Key: o.RootPins[0].Key, FromN: 1, ToN: 2, HashAtToN: sunset.Entry.Hash()}, o.RootPins[1]}
		})
		gate(open(func(*store.Options) {}), false)
		none := open(func(o *store.Options) { o.Required = nil })
		assert.ErrorContains(t, none.WriteReady(ctx), "REGISTRY_ENTRIES_FILE")
		for _, s := range []store.Store{listed, wrong, pinned, none} {
			gate(s, true)
		}

		// The gate does not hold the entry back that opens it.
		apply(t, listed, sunset)
		gate(listed, false)
		gate(pinned, false)
		gate(wrong, true)
		gate(none, true)
		_, err := listed.AppendAfter(ctx, genesis(2))
		assert.ErrorIs(t, err, did.ErrClassicalAfterSunset, "with the entry in force")
		fx.Verify(t, wholeLog(t, st))
	})
}

// A restore that takes the store back to before the sunset, under a running
// process, closes its gate until the entry is applied again. No classical write
// gets in between.
func TestWriteGateAfterARestore(t *testing.T) {
	fx := storetest.New(t)
	st := fx.Postgres(t)
	sunset := fx.Sign(did.KindSunset, value(time.Now().Add(-time.Hour)), nil, nil)
	pod := fx.Reopen(t, st, with(fx.Options(), func(o *store.Options) { o.Required = []did.SignedEntry{fx.First, sunset} }))
	apply(t, st, sunset)
	require.NoError(t, pod.WriteReady(context.Background()))

	restore(t, fx, 1)
	assert.ErrorIs(t, pod.WriteReady(context.Background()), store.ErrWriteGate)
	_, err := pod.AppendAfter(context.Background(), genesis(1))
	assert.ErrorIs(t, err, store.ErrWriteGate)
	apply(t, pod, sunset)
	require.NoError(t, pod.WriteReady(context.Background()))
	_, err = pod.AppendAfter(context.Background(), genesis(1))
	assert.ErrorIs(t, err, did.ErrClassicalAfterSunset)
	fx.Verify(t, wholeLog(t, st))
}

// A mirror's store has no gate: it is by replicating that it gets the entries.
func TestReplicateNeedsNoGate(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		sunset := fx.Sign(did.KindSunset, value(time.Now().Add(time.Hour)), nil, nil)
		mirror := fx.Reopen(t, st, with(fx.MirrorOptions(), func(o *store.Options) {
			o.Required = []did.SignedEntry{fx.First, sunset}
			o.RootPins = []did.RootPin{{Key: o.RootPins[0].Key, FromN: 1, ToN: 2, HashAtToN: sunset.Entry.Hash()}, o.RootPins[1]}
		}))
		require.NoError(t, st.SetFreeze(ctx, &store.Freeze{At: time.Now(), Reason: "set on the mirror by mistake"}))
		at, op := storeNow(t, st).Add(time.Second), genesis(1)
		require.NoError(t, replicate(ctx, mirror, sealed(t, fx.Receipt, 2, op, at, nil), op, 1))
		require.NoError(t, replicateEntry(ctx, mirror, sealedEntry(t, fx.Receipt, 3, sunset, at.Add(time.Second))))
	})
}

// WriteReady answers for the receipt key as well, before a client finds out.
func TestWriteReadyChecksTheReceiptKey(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, k1 store.Store) {
		ctx := context.Background()
		k2, mirror := on2(t, fx, k1), fx.Reopen(t, k1, fx.MirrorOptions())
		ready := func(st store.Store, want error) {
			t.Helper()
			assert.ErrorIs(t, st.WriteReady(ctx), want)
		}
		ready(k1, nil)
		ready(k2, store.ErrReceiptKeyNotInForce)
		ready(mirror, store.ErrReceiptKeyNotInForce)
		apply(t, k1, addReceipt2(fx))
		ready(k2, nil)
		apply(t, k2, retireReceipt(fx, 2))
		ready(k1, store.ErrReceiptKeyNotInForce)
		ready(k2, nil)
	})
}
