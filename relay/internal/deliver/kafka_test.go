package deliver

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kadm"
)

// shortRetryAfter makes a minute's Retry-After pass quickly.
func shortRetryAfter(t *testing.T) {
	old := maxRetryAfter
	maxRetryAfter = 20 * time.Millisecond
	t.Cleanup(func() { maxRetryAfter = old })
}

func committedOffsets(b *bed, node string) []int64 {
	b.t.Helper()
	offs, err := kadm.NewClient(b.prod).FetchOffsets(b.t.Context(), "node-relay."+node)
	if err != nil {
		return nil
	}
	var out []int64
	offs.Each(func(o kadm.OffsetResponse) {
		if o.At > 0 {
			out = append(out, o.At)
		}
	})
	return out
}

// deleteBefore drops the records before offset in key's partition.
func deleteBefore(b *bed, key string, offset int64) {
	b.t.Helper()
	adm := kadm.NewClient(b.prod)
	ends, err := adm.ListEndOffsets(b.t.Context(), signalsTopic)
	require.NoError(b.t, err)
	ends.Each(func(o kadm.ListedOffset) {
		if o.Offset == 0 {
			return
		}
		var to kadm.Offsets
		to.AddOffset(o.Topic, o.Partition, offset, -1)
		_, err := adm.DeleteRecords(b.t.Context(), to)
		require.NoError(b.t, err)
	})
}
