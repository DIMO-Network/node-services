package store

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Replicate keeps the central registry's seq and createdAt, refuses a seq at
// or below the head, and checks the DID's head like AppendAfter.
func TestReplicate(t *testing.T) {
	for name, st := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			stamp := time.Now().UnixNano()
			a := fmt.Sprintf("did:dimo:repa%d", stamp)
			b := fmt.Sprintf("did:dimo:repb%d", stamp)
			// Above anything a shared Postgres test database already holds.
			base, err := st.HeadSeq(ctx)
			require.NoError(t, err)
			base += 1000

			at := time.Date(2026, 11, 30, 10, 0, 0, 123456000, time.UTC)
			op := &did.Operation{Type: did.OpTypeCreate}
			require.NoError(t, st.Replicate(ctx, OperationRecord{Seq: base + 3, DID: a, CID: "a1", Operation: *op, CreatedAt: at}, ""))
			// Seqs may skip.
			require.NoError(t, st.Replicate(ctx, OperationRecord{Seq: base + 7, DID: a, CID: "a2", Operation: *op, CreatedAt: at.Add(time.Second)}, "a1"))

			assert.ErrorIs(t, st.Replicate(ctx, OperationRecord{Seq: base + 7, DID: b, CID: "b1", Operation: *op, CreatedAt: at}, ""), ErrSeqOrder, "a seq already held")
			assert.ErrorIs(t, st.Replicate(ctx, OperationRecord{Seq: base + 5, DID: b, CID: "b1", Operation: *op, CreatedAt: at}, ""), ErrSeqOrder, "a seq below the head")
			assert.ErrorIs(t, st.Replicate(ctx, OperationRecord{Seq: base + 8, DID: a, CID: "a3", Operation: *op, CreatedAt: at}, "a1"), ErrHeadChanged)

			head, err := st.HeadSeq(ctx)
			require.NoError(t, err)
			assert.Equal(t, base+7, head)

			recs, err := st.Export(ctx, base, 10)
			require.NoError(t, err)
			require.Len(t, recs, 2)
			assert.Equal(t, base+3, recs[0].Seq)
			assert.Equal(t, base+7, recs[1].Seq)
			assert.True(t, at.Equal(recs[0].CreatedAt), "createdAt is the central registry's, not the mirror's")
			assert.Equal(t, time.UTC, recs[0].CreatedAt.Location())

			latest, err := st.GetLatest(ctx, a)
			require.NoError(t, err)
			assert.Equal(t, "a2", latest.CID)
		})
	}
}

// An append after a replicated record numbers above it: a mirror promoted to
// central registry continues the order.
func TestAppendAfterReplicateContinuesTheOrder(t *testing.T) {
	for name, st := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			stamp := time.Now().UnixNano()
			base, err := st.HeadSeq(ctx)
			require.NoError(t, err)
			op := &did.Operation{Type: did.OpTypeCreate}
			require.NoError(t, st.Replicate(ctx, OperationRecord{Seq: base + 50, DID: fmt.Sprintf("did:dimo:promoa%d", stamp), CID: "p1", Operation: *op, CreatedAt: time.Now()}, ""))
			seq, err := st.AppendAfter(ctx, fmt.Sprintf("did:dimo:promob%d", stamp), "", "p2", op)
			require.NoError(t, err)
			assert.Greater(t, seq, base+50)
		})
	}
}
