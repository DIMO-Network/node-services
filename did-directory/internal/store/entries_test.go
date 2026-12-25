package store_test

import (
	"context"
	"crypto/mldsa"
	"math"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/optest"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// addReceipt2 and retireReceipt are the two entries of a rotation from Receipt
// to Receipt2.
func addReceipt2(fx *storetest.Fixture) did.SignedEntry {
	return fx.Sign(did.KindReceiptKey, nil, storetest.Ptr(fx.Receipt2.DIDKey()), nil)
}

func retireReceipt(fx *storetest.Fixture, lastSeq int64) did.SignedEntry {
	return fx.Sign(did.KindReceiptKey, nil, storetest.Ptr(fx.Receipt.DIDKey()), &lastSeq)
}

// recovery replaces every receipt key by Receipt2.
func recovery(fx *storetest.Fixture, lastSeq int64, signedAt time.Time) did.SignedEntry {
	return fx.Sign(did.KindReceiptRecovery, value(signedAt), storetest.Ptr(fx.Receipt2.DIDKey()), &lastSeq)
}

// newRoot is a root key that no fixture pins.
func newRoot(t *testing.T) didkey.Signer {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	root, err := didkey.NewMLDSASigner(key)
	require.NoError(t, err)
	return root
}

// on2 is a second process on st's records, whose receipt key is Receipt2.
func on2(t *testing.T, fx *storetest.Fixture, st store.Store) store.Store {
	t.Helper()
	return fx.Reopen(t, st, with(fx.Options(), func(o *store.Options) { o.ReceiptKey = fx.Receipt2 }))
}

// writesNothing checks that a process whose receipt key is not in force stores
// neither an operation nor an entry.
func writesNothing(t *testing.T, fx *storetest.Fixture, st store.Store) {
	t.Helper()
	before := headSeq(t, st)
	_, err := st.AppendAfter(context.Background(), genesis(99))
	assert.ErrorIs(t, err, store.ErrReceiptKeyNotInForce)
	fork := *fx
	_, err = st.ApplyEntry(context.Background(), fork.Sign(did.KindSunset, value(time.Now()), nil, nil), false)
	assert.ErrorIs(t, err, store.ErrReceiptKeyNotInForce)
	assert.Equal(t, before, headSeq(t, st))
}

func TestApplyEntry(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		_, err := st.ApplyEntry(ctx, fx.First, false)
		assert.ErrorIs(t, err, store.ErrEntryHeld)
		sunset := fx.Sign(did.KindSunset, value(time.Now().Add(time.Hour)), nil, nil)
		rec := apply(t, st, sunset)
		assert.Equal(t, int64(2), rec.Entry.Entry.N)
		_, err = st.ApplyEntry(ctx, sunset, false)
		assert.ErrorIs(t, err, store.ErrEntryHeld)

		// Another entry under a number that is taken, and one that skips a number.
		other := storetest.New(t)
		_, err = st.ApplyEntry(ctx, other.Sign(did.KindSunset, nil, nil, nil), false)
		assert.ErrorIs(t, err, did.ErrRegistryEntry)
		skip := *fx
		skip.Sign(did.KindSunset, nil, nil, nil)
		_, err = st.ApplyEntry(ctx, skip.Sign(did.KindSunset, value(time.Now()), nil, nil), false)
		assert.ErrorIs(t, err, did.ErrRegistryEntry)
		forged := *fx
		_, err = st.ApplyEntry(ctx, forged.Sign(did.KindRootKey, nil, storetest.Ptr(fx.Roots[0].DIDKey()), storetest.Ptr(int64(1)), fx.Roots[0]), false)
		assert.ErrorIs(t, err, did.ErrRegistryEntry, "one root cannot change the roots")

		entries, err := st.Entries(ctx)
		require.NoError(t, err)
		require.Len(t, entries, 2)
		assert.Equal(t, *rec, entries[1])
		assert.Equal(t, fx.First, entries[0].Entry)
		lines := wholeLog(t, st)
		require.Len(t, lines, 2)
		assert.Equal(t, rec.Line(), *lines[1].Entry)
		state, _ := fx.Verify(t, lines)
		inForce, err := st.Registry(ctx)
		require.NoError(t, err)
		assert.Equal(t, state.Hash(), inForce.Hash())
		assert.Equal(t, sunset.Entry.Value, inForce.SunsetValue())
	})
}

// A sunset that has passed cannot be loosened, and the time that says whether it
// has is the stamped one.
func TestEntryIsJudgedAtTheStampedTime(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		now := storeNow(t, st)
		apply(t, st, fx.Sign(did.KindSunset, value(now.Add(time.Hour)), nil, nil))
		apply(t, st, fx.Sign(did.KindSunset, value(now.Add(2*time.Hour)), nil, nil)) // still ahead
		apply(t, st, fx.Sign(did.KindSunset, value(now.Add(-time.Second)), nil, nil))
		_, err := st.ApplyEntry(ctx, fx.Sign(did.KindSunset, nil, nil, nil), false)
		assert.ErrorIs(t, err, did.ErrSunsetChange)
	})
}

// A pod that got its receipt key before the entry that adds it, or is still on
// one that an entry retired, writes nothing.
func TestPodOnTheWrongReceiptKeyWritesNothing(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		early := on2(t, fx, st)
		writesNothing(t, fx, early)
		add := addReceipt2(fx)
		_, err := early.ApplyEntry(context.Background(), add, false)
		assert.ErrorIs(t, err, store.ErrReceiptKeyNotInForce, "a key cannot vouch for its own entry")
		apply(t, st, add)
		write(t, early, genesis(1))

		retire := retireReceipt(fx, headSeq(t, st))
		_, err = st.ApplyEntry(context.Background(), retire, false)
		assert.ErrorIs(t, err, store.ErrReceiptKeyNotInForce, "nor for its own retirement")
		apply(t, early, retire)
		writesNothing(t, fx, st)
		write(t, early, genesis(2))
		_, keyNs := fx.Verify(t, wholeLog(t, st))
		assert.Equal(t, []int64{1, 1, 2, 2, 2}, keyNs)
	})
}

// A new log's first entry is receipted by the key it authorizes, so only the
// process that has that key can write it, and nothing comes before it.
func TestFirstEntryNeedsItsOwnKey(t *testing.T) {
	fx := storetest.New(t)
	for name, open := range map[string]func(t *testing.T, o store.Options) store.Store{
		"memory": func(t *testing.T, o store.Options) store.Store {
			st, err := store.NewMemoryStore(o)
			require.NoError(t, err)
			return st
		},
		"postgres": func(t *testing.T, o store.Options) store.Store {
			f := *fx
			f.DSN = storetest.Schema(t)
			return f.Reopen(t, nil, o)
		},
	} {
		t.Run(name, func(t *testing.T) {
			st := open(t, with(fx.Options(), func(o *store.Options) { o.ReceiptKey = fx.Receipt2 }))
			assert.Zero(t, headSeq(t, st))
			_, err := st.ApplyEntry(context.Background(), fx.First, false)
			assert.ErrorIs(t, err, store.ErrReceiptKeyNotInForce)
			_, err = st.AppendAfter(context.Background(), genesis(1))
			assert.ErrorIs(t, err, store.ErrWriteGate)
			assert.Empty(t, wholeLog(t, st))
			entries, err := st.Entries(context.Background())
			require.NoError(t, err)
			assert.Empty(t, entries)
		})
	}
}

// Two processes write all through a rotation, the one that switches last with
// the old key. Every record verifies afterwards, and no write is lost but those
// that a process on the wrong key was refused.
func TestRotationStrandsNothing(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, k1 store.Store) {
		ctx := context.Background()
		k2 := on2(t, fx, k1)
		i := 0
		both := func(n int) (refused1, refused2 int) {
			var wg sync.WaitGroup
			for _, w := range []struct {
				st      store.Store
				refused *int
			}{{k1, &refused1}, {k2, &refused2}} {
				from := i
				i += n
				wg.Go(func() {
					for j := range n {
						if _, err := w.st.AppendAfter(ctx, genesis(from+j)); err != nil {
							assert.ErrorIs(t, err, store.ErrReceiptKeyNotInForce)
							*w.refused++
						}
					}
				})
			}
			wg.Wait()
			return refused1, refused2
		}
		no1, no2 := both(6)
		assert.Equal(t, []int{0, 6}, []int{no1, no2}, "before the add")

		var wg sync.WaitGroup
		wg.Go(func() { both(12) })
		apply(t, k1, addReceipt2(fx))
		wg.Wait()
		no1, no2 = both(6)
		assert.Equal(t, []int{0, 0}, []int{no1, no2}, "with both keys")

		// Every pod is on Receipt2 now. The last seq that Receipt signed is read
		// from the log.
		lines, last := wholeLog(t, k1), int64(0)
		_, keyNs := fx.Verify(t, lines)
		for i, n := range keyNs {
			if n == 1 {
				last = lines[i].Seq()
			}
		}
		apply(t, k2, retireReceipt(fx, last))
		no1, no2 = both(6)
		assert.Equal(t, []int{6, 0}, []int{no1, no2}, "after the retire")
		fx.Verify(t, wholeLog(t, k1))
	})
}

// restore puts the database back to where it held records up to seq, sequence
// included, as a point-in-time restore does.
func restore(t *testing.T, fx *storetest.Fixture, seq int64) {
	t.Helper()
	ctx := context.Background()
	conn := connect(t, fx)
	for _, sql := range []string{`DELETE FROM operations WHERE seq > $1`, `DELETE FROM registry_entries WHERE seq > $1`,
		`SELECT setval('operations_seq_seq', $1)`} {
		_, err := conn.Exec(ctx, sql, seq)
		require.NoError(t, err)
	}
}

// A straggler still on the old key writes after the operator read the lastSeq.
// The retire would strand that record, an operation or an entry, so it is
// refused and signed again.
func TestRetireOvertakenByAStragglerIsRefused(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, k1 store.Store) {
		ctx := context.Background()
		k2 := on2(t, fx, k1)
		overtaken := func(last int64) {
			t.Helper()
			fork := *fx
			_, err := k2.ApplyEntry(ctx, retireReceipt(&fork, last), false)
			assert.ErrorIs(t, err, did.ErrRegistryEntry)
		}
		apply(t, k1, addReceipt2(fx))
		last := headSeq(t, k1)
		write(t, k2, genesis(1))
		write(t, k1, genesis(2)) // the straggler
		write(t, k2, genesis(3))
		overtaken(last)

		last = headSeq(t, k1) - 1
		apply(t, k1, fx.Sign(did.KindSunset, value(time.Now().Add(time.Hour)), nil, nil)) // again, with an entry
		straggler := headSeq(t, k1)
		write(t, k2, genesis(4))
		overtaken(last)
		overtaken(straggler - 1)
		apply(t, k2, retireReceipt(fx, straggler))
		fx.Verify(t, wholeLog(t, k1))
	})
}

// A restored log ends before the lastSeq of an entry that is applied again. Such
// an entry is refused, as a mistyped one is, until the operator says that the
// store was restored. It then goes behind its lastSeq.
func TestRestoreBeforeARetire(t *testing.T) {
	kinds := map[string]func(fx *storetest.Fixture, last int64, now time.Time) did.SignedEntry{
		"a retire":   func(fx *storetest.Fixture, last int64, _ time.Time) did.SignedEntry { return retireReceipt(fx, last) },
		"a recovery": recovery,
	}
	for name, sign := range kinds {
		t.Run(name, func(t *testing.T) {
			storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, k1 store.Store) {
				ctx := context.Background()
				if name == "a retire" {
					apply(t, k1, addReceipt2(fx))
				}
				k2 := on2(t, fx, k1)
				write(t, k1, genesis(1))
				const last = 1000 // where the log ended before the restore

				// What no log could take moves nothing, however it is applied.
				fork := *fx
				bad := sign(&fork, last, storeNow(t, k1))
				bad.Sigs = []did.RootSig{{Root: fx.Roots[0].DIDKey(), Sig: "AAAA"}}
				fork = *fx
				endless := sign(&fork, math.MaxInt64, storeNow(t, k1))
				for _, e := range []did.SignedEntry{bad, endless} {
					_, err := k2.ApplyEntry(ctx, e, true)
					assert.ErrorIs(t, err, did.ErrRegistryEntry)
				}

				e := sign(fx, last, storeNow(t, k1))
				_, err := k2.ApplyEntry(ctx, e, false)
				assert.ErrorIs(t, err, did.ErrRegistryEntry)
				assert.Less(t, write(t, k1, genesis(2)).Seq, int64(20), "the sequence has not moved")

				rec, err := k2.ApplyEntry(ctx, e, true)
				require.NoError(t, err)
				assert.Equal(t, int64(last+1), rec.Seq)
				assert.Equal(t, int64(last+2), write(t, k2, genesis(3)).Seq)
				writesNothing(t, fx, k1)
				fx.Verify(t, wholeLog(t, k1))
			})
		})
	}
}

// afterRestore changes nothing for an entry that has its place already.
func TestAfterRestoreMovesOnlyWhatNeedsIt(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		rec, err := st.ApplyEntry(ctx, addReceipt2(fx), true)
		require.NoError(t, err)
		assert.Equal(t, int64(2), rec.Seq)
		rec, err = on2(t, fx, st).ApplyEntry(ctx, retireReceipt(fx, 2), true)
		require.NoError(t, err)
		assert.Equal(t, int64(3), rec.Seq)
	})
}

// The only receipt key is lost. Both roots replace it, in the store of a process
// that has the new one.
func TestLostReceiptKeyRecovery(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, k1 store.Store) {
		ctx := context.Background()
		write(t, k1, genesis(1))
		k2 := on2(t, fx, k1)
		writesNothing(t, fx, k2)

		// A record stored after the lastSeq voids the recovery: the pods were
		// not stopped.
		fork := *fx
		void := recovery(&fork, headSeq(t, k1), storeNow(t, k1))
		write(t, k1, genesis(2))
		_, err := k2.ApplyEntry(ctx, void, false)
		assert.ErrorIs(t, err, did.ErrRegistryEntry)
		// Nor may it be stored before the time it was signed at.
		fork = *fx
		_, err = k2.ApplyEntry(ctx, recovery(&fork, headSeq(t, k1), storeNow(t, k1).Add(time.Minute)), false)
		assert.ErrorIs(t, err, did.ErrRegistryEntry)

		e := recovery(fx, headSeq(t, k1), storeNow(t, k1))
		_, err = k1.ApplyEntry(ctx, e, false)
		assert.ErrorIs(t, err, store.ErrReceiptKeyNotInForce, "only the new key can vouch for it")
		apply(t, k2, e)
		writesNothing(t, fx, k1)
		write(t, k2, genesis(3))
		apply(t, k2, fx.Sign(did.KindSunset, value(time.Now().Add(time.Hour)), nil, nil))
		_, keyNs := fx.Verify(t, wholeLog(t, k1))
		assert.Equal(t, []int64{1, 1, 1, 2, 2, 2}, keyNs)

		// The new key's records count from its own entry on.
		third, _ := optest.NewPQSigner(t)
		apply(t, k2, fx.Sign(did.KindReceiptKey, nil, storetest.Ptr(third.DIDKey()), nil))
		k3 := fx.Reopen(t, k1, with(fx.Options(), func(o *store.Options) { o.ReceiptKey = third }))
		signedUpTo := headSeq(t, k1)
		write(t, k3, genesis(4))
		fork = *fx
		_, err = k3.ApplyEntry(ctx, fork.Sign(did.KindReceiptKey, nil, storetest.Ptr(fx.Receipt2.DIDKey()), storetest.Ptr(signedUpTo-1)), false)
		assert.ErrorIs(t, err, did.ErrRegistryEntry)
		apply(t, k3, fx.Sign(did.KindReceiptKey, nil, storetest.Ptr(fx.Receipt2.DIDKey()), &signedUpTo))
		fx.Verify(t, wholeLog(t, k1))
	})
}

// A process that was running before an entry was applied by another holds the
// next write to it.
func TestRunningReplicaEnforcesANewEntry(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, a store.Store) {
		b := fx.Reopen(t, a, fx.Options())
		write(t, b, genesis(1)) // b has read the entries
		apply(t, a, fx.Sign(did.KindSunset, value(time.Now()), nil, nil))
		_, err := b.AppendAfter(context.Background(), genesis(2))
		assert.ErrorIs(t, err, did.ErrClassicalAfterSunset)
		write(t, b, request("did:dimo:a", "", "a1", locked(fx)))
		fx.Verify(t, wholeLog(t, b))
	})
}

// The same entry stored again at another seq, as after a restore under a running
// process, has the same hash but puts its key in force elsewhere. A process that
// went by the hash would go by the old place.
func TestRestoredEntryIsReadAgain(t *testing.T) {
	fx := storetest.New(t)
	st := fx.Postgres(t)
	k2 := on2(t, fx, st)
	add := addReceipt2(fx)
	ctx := context.Background()
	for i := range 5 {
		write(t, st, genesis(i))
	}
	apply(t, st, add)
	write(t, k2, genesis(5))

	restore(t, fx, 1)
	assert.Equal(t, int64(2), apply(t, st, add).Seq)
	assert.Equal(t, int64(3), write(t, k2, genesis(5)).Seq)
	state, err := k2.Registry(ctx)
	require.NoError(t, err)
	_, ok := state.ReceiptKeyN(fx.Receipt2.DIDKey(), 3)
	assert.True(t, ok)
	fx.Verify(t, wholeLog(t, st))
}

// The memory store judges only the entries that came since the state that it has. Asked
// after each entry or after a few, it says what all of them say that are judged from the
// first on, whatever the entries change. A store that is opened on the same records with
// other root keys judges them all.
func TestMemoryStoreGoesOnFromItsState(t *testing.T) {
	ctx := context.Background()
	fx := storetest.New(t)
	k1 := fx.Memory(t)
	k2 := on2(t, fx, k1)
	last, _ := optest.NewPQSigner(t)
	k3 := fx.Reopen(t, k1, with(fx.Options(), func(o *store.Options) { o.ReceiptKey = last }))
	root, now := newRoot(t), storeNow(t, k1)

	each, some := fx.Reopen(t, k1, fx.MirrorOptions()), fx.Reopen(t, k1, fx.MirrorOptions())
	for i, step := range []struct {
		by   store.Store // the process whose receipt key is in force
		next func(head int64) did.SignedEntry
	}{
		{k1, func(int64) did.SignedEntry { return addReceipt2(fx) }},
		{k2, func(head int64) did.SignedEntry { return retireReceipt(fx, head-1) }}, // Receipt2 has signed the last record
		{k2, func(int64) did.SignedEntry { return fx.Sign(did.KindSunset, value(now.Add(time.Hour)), nil, nil) }},
		{k2, func(int64) did.SignedEntry { return fx.Sign(did.KindRootKey, nil, storetest.Ptr(root.DIDKey()), nil) }},
		{k2, func(head int64) did.SignedEntry {
			return fx.Sign(did.KindRootKey, nil, storetest.Ptr(fx.Roots[1].DIDKey()), &head, fx.Roots[0], root)
		}},
		{k3, func(head int64) did.SignedEntry {
			return fx.Sign(did.KindReceiptRecovery, value(now), storetest.Ptr(last.DIDKey()), &head, fx.Roots[0], root)
		}},
		{k3, func(int64) did.SignedEntry { return fx.Sign(did.KindSunset, value(now), nil, nil, root) }},
	} {
		n := int64(i + 2)
		apply(t, step.by, step.next(headSeq(t, k1)))
		writer := step.by
		if n == 2 {
			writer = k2
		}
		write(t, writer, request(genesis(i).DID, "", "cid", locked(fx)))

		want, err := fx.Reopen(t, k1, fx.MirrorOptions()).Registry(ctx)
		require.NoError(t, err)
		require.Equal(t, n, want.N())
		got, err := each.Registry(ctx)
		require.NoError(t, err)
		assert.Equal(t, want, got, "entry %d", n)
		if n%3 == 2 {
			got, err = some.Registry(ctx)
			require.NoError(t, err)
			assert.Equal(t, want, got, "up to entry %d", n)
		}
	}
	fx.Verify(t, wholeLog(t, k1))

	_, err := k1.Reopen(with(fx.MirrorOptions(), func(o *store.Options) { o.RootPins = o.RootPins[:1] }))
	require.ErrorIs(t, err, store.ErrEntriesUnfit)
	assert.ErrorContains(t, err, "stored registry entry 5", "the first one that the other root signed")
}

// A store whose entries do not fit the pins or the network it is opened with is
// not opened: whatever it answered would rest on the wrong keys.
func TestStoreThatDoesNotFitItsOptions(t *testing.T) {
	fx := storetest.New(t)
	memory := fx.Memory(t)
	for name, change := range map[string]func(*store.Options){
		"another network": func(o *store.Options) { o.Network = "const1" },
		"no pins":         func(o *store.Options) { o.RootPins = nil },
		"other pins":      func(o *store.Options) { o.RootPins = o.RootPins[1:] },
		"another hash for entry 1": func(o *store.Options) {
			other := storetest.New(t).Sign(did.KindSunset, nil, nil, nil)
			pin := o.RootPins[0]
			pin.ToN, pin.HashAtToN = 1, other.Entry.Hash()
			o.RootPins = []did.RootPin{pin, o.RootPins[1]}
		},
	} {
		_, err := memory.Reopen(with(fx.Options(), change))
		assert.Error(t, err, name)
	}
	t.Run("postgres", func(t *testing.T) {
		fx.Postgres(t)
		_, err := store.NewPostgresStore(context.Background(), fx.DSN,
			with(fx.Options(), func(o *store.Options) { o.Network = "const1" }), zerolog.Nop())
		assert.ErrorContains(t, err, "entry 1")
	})
}

// Two mirrors share a store, and only one has the pins of a new root. The entry
// that the root signed is stored, and says nothing about the next record that
// the other one brings: that one must not take it for a verdict and stop.
func TestStoredEntryThatDoesNotFitIsNoVerdict(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		oldPins := fx.Reopen(t, st, fx.MirrorOptions())
		newRoot := newRoot(t)
		newPins := fx.Reopen(t, st, with(fx.MirrorOptions(), func(o *store.Options) {
			o.RootPins = append(slices.Clone(o.RootPins), did.RootPin{Key: newRoot.DIDKey(), FromN: 2})
		}))
		at := storeNow(t, st).Add(time.Second)
		sunset := value(at.Add(time.Hour))
		require.NoError(t, replicateEntry(ctx, newPins, sealedEntry(t, fx.Receipt, 2, fx.Sign(did.KindSunset, sunset, nil, nil, newRoot), at)))

		op := genesis(1)
		next := fx.Sign(did.KindSunset, nil, nil, nil)
		_, registry := oldPins.Registry(ctx)
		for name, err := range map[string]error{
			"an operation": replicate(ctx, oldPins, sealed(t, fx.Receipt, 3, op, at.Add(time.Second), sunset), op, 2),
			"an entry":     replicateEntry(ctx, oldPins, sealedEntry(t, fx.Receipt, 3, next, at.Add(time.Second))),
			"Registry":     registry,
			"WriteReady":   oldPins.WriteReady(ctx),
		} {
			require.Error(t, err, name)
			for _, verdict := range []error{did.ErrRegistryEntry, did.ErrSunsetChange, did.ErrCreatedAtOrder, did.ErrReceipt} {
				assert.NotErrorIs(t, err, verdict, name)
			}
			assert.ErrorIs(t, err, store.ErrEntriesUnfit, name)
			assert.ErrorContains(t, err, "stored registry entry 2", name)
			assert.ErrorContains(t, err, "root keys", name)
		}
		require.NoError(t, replicate(ctx, newPins, sealed(t, fx.Receipt, 3, op, at.Add(time.Second), sunset), op, 2))
	})
}
