package webhookdispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// hangingSender gives no answer: the call ends with its client's patience, or with
// the job's.
type hangingSender struct {
	patience time.Duration
	calls    int
}

func (s *hangingSender) SendWebhookBody(ctx context.Context, _ *models.Trigger, _ []byte) error {
	s.calls++
	select {
	case <-time.After(s.patience):
	case <-ctx.Done():
	}
	return webhookUnreachable()
}

// An endpoint that never answers fails from the first job on, also when the job's
// time ends in the pause before the next try.
func TestDispatcher_EveryJobOfAHangingEndpointCounts(t *testing.T) {
	t.Parallel()
	repo := &failureRepo{failed: map[string]int{}}
	sender := &hangingSender{patience: 100 * time.Millisecond}
	d := New(Config{MaxFailureCount: 5, RetryAttempts: 2, RetryInitialDelay: 20 * time.Millisecond, JobTimeout: 175 * time.Millisecond,
		HostBreakerThreshold: -1, FailureFlushInterval: -1}, sender, nil, nil, repo, zerolog.Nop())
	for i := range 3 {
		require.NoError(t, d.Enqueue(t.Context(), sampleJob()))
		require.Equal(t, i+1, repo.failed["t-1"])
	}
	require.Equal(t, 6, sender.calls)
}
