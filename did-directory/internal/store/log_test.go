package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/DIMO-Network/node-services/did-directory/internal/store"
	"github.com/DIMO-Network/node-services/did-directory/internal/store/storetest"
	"github.com/DIMO-Network/node-services/did-directory/pkg/didkey"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// LogSize answers how many operations a DID's log holds, and how large they are,
// without reading them, so a full log is refused unread. The bytes are those of
// the encoding that did.MaxLogBytes is about.
func TestLogSize(t *testing.T) {
	storetest.Each(t, func(t *testing.T, _ *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		size := func(d string) (int, int64) {
			t.Helper()
			ops, bytes, err := st.LogSize(ctx, d)
			require.NoError(t, err)
			return ops, bytes
		}
		ops, bytes := size("did:dimo:a")
		assert.Zero(t, ops, "a DID the store does not hold")
		assert.Zero(t, bytes)

		head, want := "", int64(0)
		for i := range 3 {
			// JSONB would store the last one shorter than it is encoded.
			op := signedBy(didkey.AlgES256, did.Operation{AlsoKnownAs: []string{fmt.Sprintf("at://%d", i), "<é>"}})
			raw, err := json.Marshal(op)
			require.NoError(t, err)
			want += int64(len(raw))
			cid := fmt.Sprintf("cid-%d", i)
			write(t, st, request("did:dimo:a", head, cid, op))
			head = cid
		}
		write(t, st, request("did:dimo:b", "", "cid-b", classical()))

		ops, bytes = size("did:dimo:a")
		assert.Equal(t, 3, ops)
		assert.Equal(t, want, bytes)
		ops, _ = size("did:dimo:b")
		assert.Equal(t, 1, ops, "other DIDs are not counted")

		log, err := st.GetLog(ctx, "did:dimo:a")
		require.NoError(t, err)
		assert.Len(t, log, 3, "LogSize agrees with the log")
	})
}

// Head tells a DID that the store does not hold from a read that failed.
func TestHead(t *testing.T) {
	storetest.Each(t, func(t *testing.T, _ *storetest.Fixture, st store.Store) {
		_, _, ok, err := st.Head(context.Background(), "did:dimo:a")
		require.NoError(t, err)
		assert.False(t, ok)
		write(t, st, request("did:dimo:a", "", "one", classical()))
		write(t, st, request("did:dimo:a", "one", "two", signedBy(didkey.AlgES256, did.Operation{AlsoKnownAs: []string{"at://b"}})))
		op, cid, ok, err := st.Head(context.Background(), "did:dimo:a")
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, "two", cid)
		assert.Equal(t, []string{"at://b"}, op.AlsoKnownAs)
	})

	t.Run("a failed read", func(t *testing.T) {
		st := storetest.Postgres(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, _, _, err := st.Head(ctx, "did:dimo:a")
		assert.ErrorIs(t, err, context.Canceled)
	})
}

// AppendAfter returns the seq it stored the operation at, Export carries it,
// and HeadSeq is the highest one.
func TestAppendAfterReturnsSeq(t *testing.T) {
	storetest.Each(t, func(t *testing.T, _ *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		before := headSeq(t, st)
		s1 := write(t, st, request("did:dimo:a", "", "cid-1", classical())).Seq
		s2 := write(t, st, request("did:dimo:a", "cid-1", "cid-2", classical())).Seq
		assert.Greater(t, s1, before)
		assert.Greater(t, s2, s1)
		assert.Equal(t, s2, headSeq(t, st))

		lines, err := st.Export(ctx, s1-1, 2)
		require.NoError(t, err)
		require.Len(t, lines, 2)
		assert.Equal(t, s1, lines[0].Op.Seq)

		_, err = st.AppendAfter(ctx, request("did:dimo:a", "cid-1", "cid-rival", classical()))
		assert.ErrorIs(t, err, store.ErrHeadChanged)
	})
}

// A reader that pages Export by seq while operations and registry entries are
// written, by two processes, sees every record. A seq that became visible late,
// or an entry read a moment after the operations beside it, would be passed for
// good.
func TestExportMergesEntriesInOneSnapshot(t *testing.T) {
	storetest.Each(t, func(t *testing.T, fx *storetest.Fixture, st store.Store) {
		ctx := context.Background()
		const writers, perWriter, entries = 8, 20, 30
		signed := make([]did.SignedEntry, entries)
		for i := range signed {
			// Every value is in the future, so any may follow any other.
			signed[i] = fx.Sign(did.KindSunset, storetest.Ptr(fmt.Sprintf("%d-01-01T00:00:00Z", 2100+i%2)), nil, nil)
		}
		replicas := []store.Store{st, fx.Reopen(t, st, fx.Options())}
		var wg sync.WaitGroup
		for w := range writers {
			wg.Go(func() {
				head := ""
				for i := range perWriter {
					cid := fmt.Sprintf("cid-%d-%d", w, i)
					_, err := replicas[w%2].AppendAfter(ctx, request(fmt.Sprintf("did:dimo:%d", w), head, cid, classical()))
					if !assert.NoError(t, err) {
						return
					}
					head = cid
				}
			})
		}
		wg.Go(func() {
			for i, e := range signed {
				_, err := replicas[i%2].ApplyEntry(ctx, e, false)
				if !assert.NoError(t, err) {
					return
				}
			}
		})
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()

		var seen []int64
		cursor, finished := int64(0), false
		for !finished {
			select {
			case <-done:
				finished = true // one last full drain below
			default:
			}
			for {
				page, err := st.Export(ctx, cursor, 3)
				require.NoError(t, err)
				for _, l := range page {
					require.Greater(t, l.Seq(), cursor)
					cursor = l.Seq()
					seen = append(seen, cursor)
				}
				if len(page) < 3 {
					break
				}
			}
		}
		assert.Len(t, seen, 1+writers*perWriter+entries)
		lines := wholeLog(t, st)
		all := make([]int64, len(lines))
		for i, l := range lines {
			all[i] = l.Seq()
		}
		assert.Equal(t, all, seen, "the cursor passed a record that became visible late")
		fx.Verify(t, lines)
	})
}

// A page of the export is of one moment. While it is read, an operation, an
// entry and another operation are stored. The page may hold none of them, or the
// first ones, but not one without those before it.
func TestExportPageHasNoGap(t *testing.T) {
	for _, table := range []string{"operations", "registry_entries"} {
		t.Run("while "+table+" is waited for", func(t *testing.T) {
			ctx := context.Background()
			fx := storetest.New(t)
			write(t, fx.Postgres(t), genesis(1))
			fx, waiting := watched(t, fx)
			reader := fx.Reopen(t, nil, fx.Options())
			tx, err := connect(t, fx).Begin(ctx)
			require.NoError(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, `LOCK TABLE `+table+` IN ACCESS EXCLUSIVE MODE`)
			require.NoError(t, err)

			var page []did.Line
			done := make(chan error)
			go func() {
				var err error
				page, err = reader.Export(ctx, 2, 10)
				done <- err
			}()
			waiting(1)
			// Rows such as a write leaves, but for the receipts.
			for _, seq := range []int{3, 5} {
				_, err = tx.Exec(ctx, `INSERT INTO operations SELECT $1::bigint, did || $1::bigint::text, cid, operation, created_at, op_bytes, pq_sunset, receipt, receipt_key_n
					FROM operations WHERE seq = 2`, seq)
				require.NoError(t, err)
			}
			_, err = tx.Exec(ctx, `INSERT INTO registry_entries SELECT 4, 2, entry, created_at, receipt, receipt_key_n FROM registry_entries`)
			require.NoError(t, err)
			require.NoError(t, tx.Commit(ctx))
			require.NoError(t, <-done)
			for i, l := range page {
				assert.Equal(t, int64(3+i), l.Seq())
			}
		})
	}
}
