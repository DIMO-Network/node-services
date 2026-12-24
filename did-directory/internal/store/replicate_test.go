package store_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A mirror's store keeps the central registry's seqs, times and receipts, so it
// serves the same lines, and refuses a record that does not come after what it
// holds.
func TestReplicateKeepsTheLines(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		mirror := fx.Reopen(t, st, fx.MirrorOptions())
		at := storeNow(t, st).Add(time.Hour)
		first := request("did:dimo:a", "", "a1", classical())
		second := request("did:dimo:a", "a1", "a2", classical())
		other := request("did:dimo:b", "", "b1", classical())

		one, two := sealed(t, fx.Receipt, 4, first, at, nil), sealed(t, fx.Receipt, 8, second, at.Add(time.Second), nil) // seqs may skip
		require.NoError(t, replicate(ctx, mirror, one, first, 1))
		require.NoError(t, replicate(ctx, mirror, two, second, 1))

		for _, seq := range []int64{8, 6, 0, -1} {
			// Behind in time as well, as a record that another replica stored is.
			line := sealed(t, fx.Receipt, seq, other, at, nil)
			assert.ErrorIs(t, replicate(ctx, mirror, line, other, 1), store.ErrSeqOrder, "%d", seq)
		}
		stale := request("did:dimo:a", "a1", "a3", classical())
		assert.ErrorIs(t, replicate(ctx, mirror, sealed(t, fx.Receipt, 9, stale, at.Add(time.Minute), nil), stale, 1), store.ErrHeadChanged)

		assert.Equal(t, int64(8), headSeq(t, mirror))
		lines := wholeLog(t, mirror)
		require.Len(t, lines, 3)
		want, err := json.Marshal([]did.Line{lines[0], {Op: &one}, {Op: &two}})
		require.NoError(t, err)
		got, err := json.Marshal(lines)
		require.NoError(t, err)
		assert.JSONEq(t, string(want), string(got))
		fx.Verify(t, lines)
		latest, err := mirror.GetLatest(ctx, "did:dimo:a")
		require.NoError(t, err)
		assert.Equal(t, "a2", latest.CID)
		assert.Equal(t, time.UTC, latest.CreatedAt.Location())

		// Promoted to central registry, it goes on above every record it
		// replicated, and later.
		rec := write(t, st, other)
		assert.Equal(t, int64(9), rec.Seq)
		assert.Equal(t, did.FormatCreatedAt(at.Add(time.Second+time.Microsecond)), did.FormatCreatedAt(rec.CreatedAt))
		fx.Verify(t, wholeLog(t, st))
	})
}

// A record goes in only if the store still ends where it was checked. If the store
// has more by then another process was first. If it has less it lost records, and
// the next one stored would hide that for good.
func TestReplicateGoesOnFromTheRecordBefore(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		mirror := fx.Reopen(t, st, fx.MirrorOptions())
		at := storeNow(t, st).Add(time.Hour)
		one, two := request("did:dimo:a", "", "a1", classical()), request("did:dimo:b", "", "b1", classical())
		require.NoError(t, mirror.Replicate(ctx, sealed(t, fx.Receipt, 4, one, at, nil), one, 1, 1))

		op, sunset := sealed(t, fx.Receipt, 9, two, at.Add(time.Second), nil), "2100-01-01T00:00:00Z"
		entry := sealedEntry(t, fx.Receipt, 9, fx.Sign(did.KindSunset, &sunset, nil, nil), at.Add(time.Second))
		for _, after := range []int64{0, 1, 5, 8} {
			assert.ErrorIs(t, mirror.Replicate(ctx, op, two, after, 1), store.ErrSeqOrder, "%d", after)
			assert.ErrorIs(t, mirror.ReplicateEntry(ctx, entry, after), store.ErrSeqOrder, "%d", after)
		}
		assert.Equal(t, int64(4), headSeq(t, mirror))
		require.NoError(t, mirror.ReplicateEntry(ctx, entry, 4))
	})
}

// createdAt goes up from record to record, whichever kind the one before is, and
// it is compared with the record that the store holds, not with what the caller
// remembers.
func TestReplicateCreatedAtOrder(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		mirror := fx.Reopen(t, st, fx.MirrorOptions())
		at := storeNow(t, st).Add(time.Hour)
		sunset := fx.Sign(did.KindSunset, value(at.Add(24*time.Hour)), nil, nil)
		s := sunset.Entry.Value
		op := request("did:dimo:a", "", "a1", classical())

		notLater := func(last time.Time, seq, entryN int64, sunset *string) {
			t.Helper()
			for _, early := range []time.Duration{0, time.Microsecond, time.Hour} {
				line := sealed(t, fx.Receipt, seq, op, last.Add(-early), sunset)
				assert.ErrorIs(t, replicate(ctx, mirror, line, op, entryN), did.ErrCreatedAtOrder, "%s before", early)
			}
		}
		b := request("did:dimo:b", "", "b1", classical())
		require.NoError(t, replicate(ctx, mirror, sealed(t, fx.Receipt, 2, b, at, nil), b, 1))
		notLater(at, 3, 1, nil) // after an operation
		for _, early := range []time.Duration{0, time.Microsecond} {
			assert.ErrorIs(t, replicateEntry(ctx, mirror, sealedEntry(t, fx.Receipt, 3, sunset, at.Add(-early))), did.ErrCreatedAtOrder,
				"an entry after an operation")
		}

		at = at.Add(time.Second)
		require.NoError(t, replicateEntry(ctx, mirror, sealedEntry(t, fx.Receipt, 3, sunset, at)))
		notLater(at, 4, 2, s) // after an entry
		assert.Equal(t, int64(3), headSeq(t, mirror))
		require.NoError(t, replicate(ctx, mirror, sealed(t, fx.Receipt, 4, op, at.Add(time.Microsecond), s), op, 2))

		c := request("did:dimo:c", "", "c1", classical())
		bad := sealed(t, fx.Receipt, 5, c, at.Add(time.Minute), s)
		bad.CreatedAt = at.Add(time.Minute).Format("2006-01-02T15:04:05.000000000Z")
		assert.ErrorIs(t, replicate(ctx, mirror, bad, c, 2), did.ErrCreatedAtFormat)
		fx.Verify(t, wholeLog(t, mirror))
	})
}

// A record that was checked under other entries than the store holds is not
// stored: the sunset or the receipt keys may differ. It is no fault of the
// record, whose time is behind the entry's too.
func TestReplicateUnderAnotherEntryIsRefused(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		one, two := fx.Reopen(t, st, fx.MirrorOptions()), fx.Reopen(t, st, fx.MirrorOptions())
		at := storeNow(t, st).Add(time.Hour)
		sunset := fx.Sign(did.KindSunset, value(at.Add(24*time.Hour)), nil, nil)
		require.NoError(t, replicateEntry(ctx, one, sealedEntry(t, fx.Receipt, 2, sunset, at)))

		// The other replica was fed a stream without the entry.
		op := request("did:dimo:a", "", "a1", classical())
		line := sealed(t, fx.Receipt, 3, op, at.Add(-time.Second), nil)
		assert.ErrorIs(t, replicate(ctx, two, line, op, 1), store.ErrEntryMoved)
		line = sealed(t, fx.Receipt, 3, op, at.Add(time.Second), sunset.Entry.Value)
		assert.ErrorIs(t, replicate(ctx, two, line, op, 3), store.ErrEntryMoved)
		assert.Equal(t, int64(2), headSeq(t, two))
		require.NoError(t, replicate(ctx, two, line, op, 2))
	})
}

// The store takes no record whose receipt a mirror could not verify after it.
func TestReplicateChecksTheReceipt(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		mirror := fx.Reopen(t, st, fx.MirrorOptions())
		at := storeNow(t, st).Add(time.Hour)
		op := request("did:dimo:a", "", "a1", classical())
		good := sealed(t, fx.Receipt, 2, op, at, nil)
		for name, edit := range map[string]func(*did.OpLine){
			"none":              func(l *did.OpLine) { l.Receipt = "" },
			"another key's":     func(l *did.OpLine) { *l = sealed(t, fx.Receipt2, 2, op, at, nil) },
			"for another time":  func(l *did.OpLine) { l.CreatedAt = did.FormatCreatedAt(at.Add(time.Second)) },
			"for another CID":   func(l *did.OpLine) { l.CID = "a2" },
			"for another sig":   func(l *did.OpLine) { l.Operation.Sig = "AAAB" },
			"for a sunset":      func(l *did.OpLine) { *l = sealed(t, fx.Receipt, 2, op, at, value(at)) },
			"for another seq":   func(l *did.OpLine) { l.Seq = 3 },
			"for another DID":   func(l *did.OpLine) { l.DID = "did:dimo:b" },
			"no base64url text": func(l *did.OpLine) { l.Receipt += "=" },
		} {
			line := good
			edit(&line)
			assert.ErrorIs(t, replicate(ctx, mirror, line, op, 1), did.ErrReceipt, name)
		}

		sunset := fx.Sign(did.KindSunset, value(at.Add(24*time.Hour)), nil, nil)
		assert.ErrorIs(t, replicateEntry(ctx, mirror, sealedEntry(t, fx.Receipt2, 2, sunset, at)), did.ErrReceipt)
		assert.Equal(t, int64(1), headSeq(t, mirror))
		require.NoError(t, replicate(ctx, mirror, good, op, 1))
	})
}

// A replicated operation is judged again at its createdAt and under the store's
// sunset, not at the time it arrives.
func TestReplicateRechecksAtTheLinesTime(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		mirror := fx.Reopen(t, st, fx.MirrorOptions())
		at := storeNow(t, st).Add(time.Hour).Truncate(time.Second)
		sunset := at.Add(time.Hour)
		apply(t, st, fx.Sign(did.KindSunset, value(sunset), nil, nil))
		s := value(sunset)
		refused := func(req store.AppendRequest, at time.Time, want error) {
			t.Helper()
			err := replicate(ctx, mirror, sealed(t, fx.Receipt, 9, req, at, s), req, 2)
			var r *store.Refused
			require.ErrorAs(t, err, &r)
			if want != nil {
				assert.ErrorIs(t, err, want)
			}
		}

		transfer := request("did:dimo:car", "", "t", signedBy(didkey.AlgES256, did.Operation{Type: did.OpTypeTransfer, EffectiveAt: value(at)}))
		refused(transfer, at.Add(did.MaxClockSkew+time.Microsecond), nil)
		require.NoError(t, replicate(ctx, mirror, sealed(t, fx.Receipt, 9, transfer, at.Add(did.MaxClockSkew), s), transfer, 2))

		op := request("did:dimo:a", "", "a1", classical())
		op.DID = "did:dimo:a"
		line := sealed(t, fx.Receipt, 10, op, sunset, s)
		assert.ErrorIs(t, replicate(ctx, mirror, line, op, 2), did.ErrClassicalAfterSunset)
		require.NoError(t, replicate(ctx, mirror, sealed(t, fx.Receipt, 10, op, sunset.Add(-time.Microsecond), s), op, 2))

		ctrl := request("did:dimo:ctrl", "", "ctrl1", locked(fx))
		require.NoError(t, replicate(ctx, mirror, sealed(t, fx.Receipt, 11, ctrl, sunset, s), ctrl, 2))
		take := reveal(fx, "did:dimo:car", "t", "t2", "did:dimo:ctrl", "ctrl0")
		line = sealed(t, fx.Receipt, 12, take, sunset.Add(time.Second), s)
		assert.ErrorIs(t, replicate(ctx, mirror, line, take, 2), did.ErrStaleControllerHead)
		take = reveal(fx, "did:dimo:car", "t", "t2", "did:dimo:ctrl", "ctrl1")
		require.NoError(t, replicate(ctx, mirror, sealed(t, fx.Receipt, 12, take, sunset.Add(time.Second), s), take, 2))
		fx.Verify(t, wholeLog(t, mirror))
	})
}

// reveal is a car's change on the authority of its controller, at the
// controller's head given.
func reveal(fx *storetest.Fixture, car, head, cid, controller, controllerHead string) store.AppendRequest {
	op := locked(fx)
	op.ControlReveal = &did.ControlReveal{Controller: controller, ControllerHead: controllerHead}
	return store.AppendRequest{DID: car, ExpectedHead: head, CID: cid, Op: op, Class: did.SignerReveal,
		Controller: controller, ControllerHead: controllerHead, HeadControlled: true}
}

// A mirror judges an entry as the registry did, and against the records it
// holds: one that took a record which the entry's lastSeq leaves out finds out
// here that the record was forged.
func TestReplicateEntryIsJudged(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		mirror := fx.Reopen(t, st, fx.MirrorOptions())
		at := storeNow(t, st).Add(time.Hour)
		add := fx.Sign(did.KindReceiptKey, nil, storetest.Ptr(fx.Receipt2.DIDKey()), nil)
		line := sealedEntry(t, fx.Receipt, 2, add, at)
		forged := line
		forged.Sigs = []did.RootSig{{Root: add.Sigs[0].Root, Sig: "AAAA"}}
		assert.ErrorIs(t, replicateEntry(ctx, mirror, forged), did.ErrRegistryEntry)
		require.NoError(t, replicateEntry(ctx, mirror, line))
		assert.ErrorIs(t, replicateEntry(ctx, mirror, line), store.ErrSeqOrder)

		op := request("did:dimo:a", "", "a1", classical())
		require.NoError(t, replicate(ctx, mirror, sealed(t, fx.Receipt, 5, op, at.Add(time.Second), nil), op, 2))
		honest := *fx
		retire := fx.Sign(did.KindReceiptKey, nil, storetest.Ptr(fx.Receipt.DIDKey()), storetest.Ptr(int64(4)))
		assert.ErrorIs(t, replicateEntry(ctx, mirror, sealedEntry(t, fx.Receipt2, 6, retire, at.Add(time.Minute))), did.ErrRegistryEntry)
		retire = honest.Sign(did.KindReceiptKey, nil, storetest.Ptr(fx.Receipt.DIDKey()), storetest.Ptr(int64(5)))
		require.NoError(t, replicateEntry(ctx, mirror, sealedEntry(t, fx.Receipt2, 6, retire, at.Add(time.Minute))))

		next := request("did:dimo:b", "", "b1", classical())
		assert.ErrorIs(t, replicate(ctx, mirror, sealed(t, fx.Receipt, 7, next, at.Add(time.Hour), nil), next, 3), did.ErrReceiptRevoked)
		require.NoError(t, replicate(ctx, mirror, sealed(t, fx.Receipt2, 7, next, at.Add(time.Hour), nil), next, 3))
		fx.Verify(t, wholeLog(t, mirror))
	})
}

// A mirror has no receipt key, so nothing can be written there but what the
// central registry wrote.
func TestMirrorsStoreTakesNoWrites(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		mirror := fx.Reopen(t, st, fx.MirrorOptions())
		_, err := mirror.AppendAfter(ctx, genesis(1))
		assert.ErrorIs(t, err, store.ErrReceiptKeyNotInForce)
		_, err = mirror.ApplyEntry(ctx, fx.Sign(did.KindSunset, value(time.Now()), nil, nil), false)
		assert.ErrorIs(t, err, store.ErrReceiptKeyNotInForce)
		assert.Equal(t, int64(1), headSeq(t, mirror))
	})
}
