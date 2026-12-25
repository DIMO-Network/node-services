package webhookdispatcher

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

// outcomeLog writes down what the coalescer writes, in order.
type outcomeLog []string

func (l *outcomeLog) ResetTriggerFailureCounts(_ context.Context, triggers []*models.Trigger) error {
	for _, t := range triggers {
		*l = append(*l, "reset "+t.TargetURI)
	}
	return nil
}

func (l *outcomeLog) IncrementTriggerFailureCount(_ context.Context, t *models.Trigger, _ error, _ int) error {
	*l = append(*l, "failure "+t.TargetURI)
	return nil
}

// The outcomes of one flush: a success forgets the failures before it, not the
// one after it, and says nothing about the webhook as it was before its owner changed it.
func TestFailureCoalescer_SuccessIsForTheWebhookAsItIs(t *testing.T) {
	t.Parallel()
	var got outcomeLog
	c := newFailureCoalescer(&got, 5, 0, zerolog.Nop())
	before := &models.Trigger{ID: "w", TargetURI: "old", UpdatedAt: time.Unix(1, 0)}
	now := &models.Trigger{ID: "w", TargetURI: "new", UpdatedAt: time.Unix(2, 0)}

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
