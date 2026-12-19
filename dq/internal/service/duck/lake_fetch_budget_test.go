package duck

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/dq/internal/opbudget"
	"github.com/DIMO-Network/node-services/dq/pkg/eventrepo"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/stretchr/testify/require"
)

// countingBlobGetter serves fixed-size blobs and counts the GETs it served
// and the body bytes read from them.
type countingBlobGetter struct {
	size int
	gets atomic.Int64
	read atomic.Int64
}

func (g *countingBlobGetter) GetObject(_ context.Context, _ *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	g.gets.Add(1)
	b := bytes.Repeat([]byte("x"), g.size)
	n := int64(len(b))
	return &s3.GetObjectOutput{Body: io.NopCloser(&countingReader{r: bytes.NewReader(b), n: &g.read}), ContentLength: &n}, nil
}

type countingReader struct {
	r io.Reader
	n *atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// insertBlobEvents stores n events whose payloads live in blobs and returns
// their indexes.
func insertBlobEvents(t *testing.T, svc *Service, prefix string, n int) []cloudevent.CloudEvent[eventrepo.ObjectInfo] {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	out := make([]cloudevent.CloudEvent[eventrepo.ObjectInfo], n)
	for i := range n {
		ev := mkStoredEvent(fmt.Sprintf("%s-%d", prefix, i), "dimo.document", lakeRawSubj, now.Add(-time.Duration(i+1)*time.Minute))
		ev.DataIndexKey = eventrepo.BlobKeyPrefix + ev.ID
		ev.Data = nil
		insertRawEvent(t, svc, ev)
		out[i] = idxOf(ev)
	}
	return out
}

// Aliased cloudEvents roots of one GraphQL operation share its payload cap:
// a second call that would pass it fails, and once the operation has spent
// the cap no further blob is downloaded.
func TestListCloudEventsFromIndexes_OperationPayloadCap(t *testing.T) {
	_, svc := newLakeEventServiceForTest(t)
	getter := &countingBlobGetter{size: 100}
	lsvc := NewLakeEventService(svc, getter, nil, "bucket").WithMaxOperationPayloadBytes(250)
	first := insertBlobEvents(t, svc, "first", 2)
	second := insertBlobEvents(t, svc, "second", 1)
	third := insertBlobEvents(t, svc, "third", 3)

	ctx := opbudget.With(context.Background())
	out, err := lsvc.ListCloudEventsFromIndexes(ctx, first)
	require.NoError(t, err, "200 bytes fit the 250-byte operation cap")
	require.Len(t, out, 2)

	_, err = lsvc.ListCloudEventsFromIndexes(ctx, second)
	require.ErrorIs(t, err, ErrOperationPayloadBudgetExceeded, "300 bytes in one operation pass the cap")
	require.Equal(t, int64(3), getter.gets.Load())

	_, err = lsvc.ListCloudEventsFromIndexes(ctx, third)
	require.ErrorIs(t, err, ErrOperationPayloadBudgetExceeded)
	require.Equal(t, int64(3), getter.gets.Load(), "no blob is downloaded after the operation passed its cap")

	_, err = lsvc.GetCloudEventFromIndex(ctx, &third[0])
	require.ErrorIs(t, err, ErrOperationPayloadBudgetExceeded)
	require.Equal(t, int64(3), getter.gets.Load(), "nor on the single-event path")
}

// The single-event path (latestCloudEvent) draws on the same budget.
func TestGetCloudEventFromIndex_OperationPayloadCap(t *testing.T) {
	_, svc := newLakeEventServiceForTest(t)
	getter := &countingBlobGetter{size: 100}
	lsvc := NewLakeEventService(svc, getter, nil, "bucket").WithMaxOperationPayloadBytes(150)
	idx := insertBlobEvents(t, svc, "latest", 1)

	ctx := opbudget.With(context.Background())
	_, err := lsvc.GetCloudEventFromIndex(ctx, &idx[0])
	require.NoError(t, err)
	_, err = lsvc.GetCloudEventFromIndex(ctx, &idx[0])
	require.ErrorIs(t, err, ErrOperationPayloadBudgetExceeded)

	// A fresh operation starts from zero.
	_, err = lsvc.GetCloudEventFromIndex(opbudget.With(context.Background()), &idx[0])
	require.NoError(t, err)
}

// Inline payloads count too.
func TestListCloudEventsFromIndexes_OperationPayloadCapInline(t *testing.T) {
	lsvc, svc := newLakeEventServiceForTest(t)
	lsvc.WithMaxOperationPayloadBytes(10)
	now := time.Now().UTC().Truncate(time.Second)
	ev := mkStoredEvent("inline", "dimo.status", lakeRawSubj, now) // {"v":1}, 7 bytes
	insertRawEvent(t, svc, ev)

	ctx := opbudget.With(context.Background())
	_, err := lsvc.ListCloudEventsFromIndexes(ctx, []cloudevent.CloudEvent[eventrepo.ObjectInfo]{idxOf(ev)})
	require.NoError(t, err)
	_, err = lsvc.ListCloudEventsFromIndexes(ctx, []cloudevent.CloudEvent[eventrepo.ObjectInfo]{idxOf(ev)})
	require.ErrorIs(t, err, ErrOperationPayloadBudgetExceeded)
}

// The fetch gRPC path carries no operation budget: only the per-call cap
// applies, as before.
func TestListCloudEventsFromIndexes_NoBudgetNoOperationCap(t *testing.T) {
	_, svc := newLakeEventServiceForTest(t)
	getter := &countingBlobGetter{size: 100}
	lsvc := NewLakeEventService(svc, getter, nil, "bucket").WithMaxOperationPayloadBytes(150)
	idx := insertBlobEvents(t, svc, "grpc", 3)

	ctx := context.Background()
	for range 3 {
		out, err := lsvc.ListCloudEventsFromIndexes(ctx, idx)
		require.NoError(t, err)
		require.Len(t, out, 3)
	}
}

// By default the operation cap is 64 MiB, so one 32 MiB document fits.
func TestDefaultOperationPayloadCap(t *testing.T) {
	require.Equal(t, int64(64<<20), NewLakeEventService(nil, nil, nil, "").maxOperationPayloadBytes)
}

// Blob bytes are reserved against the operation's cap from the object's
// Content-Length before its body is read, so concurrent downloads, in one
// call or across aliased roots, never hold more than the cap: the latest
// event aliased 50 times reads one blob, not 50.
func TestOperationPayloadCapBoundsConcurrentBlobReads(t *testing.T) {
	_, svc := newLakeEventServiceForTest(t)
	getter := &countingBlobGetter{size: 100}
	lsvc := NewLakeEventService(svc, getter, nil, "bucket").WithMaxOperationPayloadBytes(150)
	idx := insertBlobEvents(t, svc, "conc", 8)

	_, err := lsvc.ListCloudEventsFromIndexes(opbudget.With(context.Background()), idx)
	require.ErrorIs(t, err, ErrOperationPayloadBudgetExceeded)
	require.LessOrEqual(t, getter.read.Load(), int64(150), "8 concurrent blob downloads read no more than the cap")

	getter.read.Store(0)
	ctx := opbudget.With(context.Background())
	errs := make(chan error, 50)
	for range 50 {
		go func() {
			_, err := lsvc.GetCloudEventFromIndex(ctx, &idx[0])
			errs <- err
		}()
	}
	failed := 0
	for range 50 {
		if err := <-errs; err != nil {
			require.ErrorIs(t, err, ErrOperationPayloadBudgetExceeded)
			require.NotContains(t, err.Error(), eventrepo.BlobKeyPrefix, "the caller's error does not name the blob key")
			failed++
		}
	}
	require.Equal(t, 49, failed)
	require.Equal(t, int64(100), getter.read.Load(), "50 aliased latest events read one blob")
}
