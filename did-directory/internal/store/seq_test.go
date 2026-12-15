package store

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/did"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// AppendAfter returns the seq it stored the operation at, Export carries it,
// and HeadSeq is the highest one.
func TestAppendAfterReturnsSeq(t *testing.T) {
	for name, st := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			stamp := time.Now().UnixNano()
			a := fmt.Sprintf("did:dimo:seqa%d", stamp)

			before, err := st.HeadSeq(ctx)
			require.NoError(t, err)

			s1, err := st.AppendAfter(ctx, a, "", "cid-1", &did.Operation{Type: did.OpTypeCreate})
			require.NoError(t, err)
			s2, err := st.AppendAfter(ctx, a, "cid-1", "cid-2", &did.Operation{Type: did.OpTypeCreate})
			require.NoError(t, err)
			assert.Greater(t, s1, before)
			assert.Greater(t, s2, s1)

			head, err := st.HeadSeq(ctx)
			require.NoError(t, err)
			assert.GreaterOrEqual(t, head, s2)

			recs, err := st.Export(ctx, s1-1, 2)
			require.NoError(t, err)
			require.NotEmpty(t, recs)
			assert.Equal(t, s1, recs[0].Seq)
			assert.Equal(t, time.UTC, recs[0].CreatedAt.Location(), "served times are UTC whatever the process's zone")

			_, err = st.AppendAfter(ctx, a, "cid-1", "cid-rival", &did.Operation{Type: did.OpTypeCreate})
			assert.ErrorIs(t, err, ErrHeadChanged)
		})
	}
}

// A reader that pages Export by seq while many writers append must see every
// operation. BIGSERIAL assigns seq at insert, so without ordered commits a
// later seq can become visible first and the reader's cursor passes the
// earlier one for good.
func TestExportCursorMissesNothingUnderConcurrentWrites(t *testing.T) {
	for name, st := range testStores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			stamp := time.Now().UnixNano()
			start, err := st.HeadSeq(ctx)
			require.NoError(t, err)

			const writers, perWriter = 16, 20
			mine := map[string]bool{}
			for w := range writers {
				mine[fmt.Sprintf("did:dimo:order%d-%02d", stamp, w)] = true
			}

			var wg sync.WaitGroup
			for w := range writers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					didStr := fmt.Sprintf("did:dimo:order%d-%02d", stamp, w)
					head := ""
					for i := range perWriter {
						cid := fmt.Sprintf("cid-%d-%02d-%03d", stamp, w, i)
						_, err := st.AppendAfter(ctx, didStr, head, cid, &did.Operation{Type: did.OpTypeCreate})
						if !assert.NoError(t, err) {
							return
						}
						head = cid
					}
				}()
			}
			done := make(chan struct{})
			go func() { wg.Wait(); close(done) }()

			seen := 0
			cursor := start
			finished := false
			for !finished {
				select {
				case <-done:
					finished = true // one last full drain below
				default:
				}
				for {
					recs, err := st.Export(ctx, cursor, 7)
					require.NoError(t, err)
					for _, r := range recs {
						require.Greater(t, r.Seq, cursor)
						cursor = r.Seq
						if mine[r.DID] {
							seen++
						}
					}
					if len(recs) < 7 {
						break
					}
				}
			}
			assert.Equal(t, writers*perWriter, seen, "the cursor passed an operation that committed late")
		})
	}
}
