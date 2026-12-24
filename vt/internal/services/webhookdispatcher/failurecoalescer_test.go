package webhookdispatcher

import (
	"context"
	"errors"
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// outcomeLog writes down what the coalescer writes, in order.
type outcomeLog []string

func (l *outcomeLog) ResetTriggerFailureCount(_ context.Context, t *models.Trigger) error {
	*l = append(*l, "reset "+t.TargetURI)
	return nil
}

func (l *outcomeLog) IncrementTriggerFailureCount(_ context.Context, t *models.Trigger, _ error, _ int) error {
	*l = append(*l, "failure "+t.TargetURI)
	return nil
}

// The outcomes of one flush: a success forgets the failures before it, not the
// one after it, and says nothing about the URL that the webhook had before.
func TestFailureCoalescer_SuccessIsForItsURL(t *testing.T) {
	t.Parallel()
	var got outcomeLog
	c := newFailureCoalescer(&got, 5, 0, zerolog.Nop())
	before := &models.Trigger{ID: "w", TargetURI: "old"}
	now := &models.Trigger{ID: "w", TargetURI: "new"}

	c.Record(now, errors.New("500"))
	c.Record(before, errors.New("500"))
	c.RecordSuccess(now)
	c.Record(now, errors.New("500"))
	c.flush(t.Context())

	require.ElementsMatch(t, []string{"failure old", "reset new", "failure new"}, got)
	var ofNow []string
	for _, o := range got {
		if o != "failure old" {
			ofNow = append(ofNow, o)
		}
	}
	require.Equal(t, []string{"reset new", "failure new"}, ofNow)
}
