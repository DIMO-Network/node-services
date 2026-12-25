package metriclistener

import (
	"context"
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookcache"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookdispatcher"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

type noSender struct{}

func (noSender) SendWebhookBody(context.Context, *models.Trigger, []byte) error { return nil }

// A webhook whose cooldown is about to begin makes no call for a reading, so it is no
// reason to drop another owner's that found no place.
func TestOverShare_ACoolingWebhookWasNotCalled(t *testing.T) {
	t.Parallel()
	hook := func(owner string, cooldown int) *webhookcache.Webhook {
		return &webhookcache.Webhook{Trigger: &models.Trigger{ID: owner, OwnerDid: owner, Status: triggersrepo.StatusEnabled, CooldownPeriod: cooldown}}
	}
	cooling, full := hook("cooling", 60), hook("full", 0)
	// It isn't running: the first call stays in the only place.
	d := webhookdispatcher.New(webhookdispatcher.Config{Workers: 1, QueueSize: 1}, noSender{}, nil, nil, nil, zerolog.Nop())
	handle := func(seq uint64, hooks ...*webhookcache.Webhook) error {
		m := &MetricListener{webhookCache: hooksByMetric{"vss.speed": hooks}, triggerEvaluator: byOwner{}, dispatcher: d, maxFailureCount: 5, enqueued: newEnqueueDedup(100)}
		ctx := vtnats.WithMsgMeta(t.Context(), vtnats.MsgMeta{Stream: "S", StreamSeq: seq, NumDelivered: 1})
		return m.HandleSignalPayload(ctx, []byte(`{"id":"ce","subject":"did:dimo:car","data":{"signals":[{"name":"speed","timestamp":"2026-12-24T10:00:00Z","valueNumber":1}]}}`))
	}
	require.NoError(t, handle(1, cooling))
	require.NoError(t, handle(2, cooling), "as during the cooldown")
	require.ErrorIs(t, handle(3, cooling, full), webhookdispatcher.ErrQueueFull)
}
