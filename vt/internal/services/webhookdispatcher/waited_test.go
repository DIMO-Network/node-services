package webhookdispatcher

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// urlSender notes where calls went, and holds the first until released.
type urlSender struct {
	first   chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	urls    []string
}

func (s *urlSender) SendWebhookBody(_ context.Context, t *models.Trigger, _ []byte) error {
	s.once.Do(func() { close(s.first); <-s.release })
	s.mu.Lock()
	defer s.mu.Unlock()
	s.urls = append(s.urls, t.TargetURI)
	return nil
}

// A call that waited behind a slow one is sent as the webhook is by then, if it is
// to be sent at all. One that isn't counts neither as a failure nor as a success.
func TestDispatcher_AJobThatWaitedIsCheckedAgain(t *testing.T) {
	t.Parallel()
	for _, waits := range []bool{true, false} {
		sender := &urlSender{first: make(chan struct{}), release: make(chan struct{})}
		repo := &failureRepo{failed: map[string]int{}}
		d := New(Config{Workers: 1, QueueSize: 10, MaxFailureCount: 5, FailureFlushInterval: -1}, sender, nil, nil, repo, zerolog.Nop())
		d.cfg.RecheckAfter = time.Hour
		if waits {
			d.cfg.RecheckAfter = 0
		}
		job := func(url string, now *models.Trigger, err error) {
			j := sampleJob()
			j.Trigger = &models.Trigger{ID: url, TargetURI: url}
			j.Recheck = func(context.Context) (*models.Trigger, error) { return now, err }
			require.NoError(t, d.Enqueue(t.Context(), j))
		}
		job("first", &models.Trigger{TargetURI: "first"}, nil)
		job("moved", &models.Trigger{TargetURI: "new"}, nil)
		job("withdrawn", nil, nil)
		job("no answer", nil, errors.New("away"))
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { _ = d.Run(ctx); close(done) }()
		<-sender.first
		close(sender.release)
		cancel()
		<-done
		if waits {
			require.ElementsMatch(t, []string{"first", "new"}, sender.urls)
		} else {
			require.ElementsMatch(t, []string{"first", "moved", "withdrawn", "no answer"}, sender.urls)
		}
		require.Empty(t, repo.failed)
	}
}
