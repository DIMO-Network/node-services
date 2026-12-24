package metriclistener

import (
	"context"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookcache"
	"github.com/stretchr/testify/require"
)

func TestWebhookID(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)

	t.Run("deterministic across calls", func(t *testing.T) {
		a := webhookID("trig-123", "src-abc", at)
		b := webhookID("trig-123", "src-abc", at)
		require.Equal(t, a, webhookID("trig-123", "src-abc", at.In(time.FixedZone("", 3600))))
		require.Equal(t, a, b, "same (trigger, source) must produce the same id")
		require.Len(t, a, 32, "128-bit hex id expected")
	})

	t.Run("distinguishes triggers", func(t *testing.T) {
		require.NotEqual(t, webhookID("trig-a", "src", at), webhookID("trig-b", "src", at))
	})

	t.Run("distinguishes sources", func(t *testing.T) {
		require.NotEqual(t, webhookID("trig", "src-1", at), webhookID("trig", "src-2", at))
	})

	t.Run("falls back to uuid when source empty", func(t *testing.T) {
		a := webhookID("trig", "", at)
		b := webhookID("trig", "", at)
		require.NotEqual(t, a, b, "no source -> uuid -> non-deterministic")
		require.NotEmpty(t, a)
	})
}

// One message can carry several readings of a signal, or several events of a name,
// under one CloudEvent ID. A receiver that drops what it has seen keeps them all.
func TestReadingsOfOneMessageHaveTheirOwnWebhookID(t *testing.T) {
	t.Parallel()
	for service, body := range map[string]string{
		triggersrepo.ServiceSignal: `{"id":"ce","subject":"did:dimo:car","data":{"signals":[{"name":"speed","timestamp":"2026-12-24T10:00:00Z","valueNumber":1},{"name":"speed","timestamp":"2026-12-24T10:00:00.25Z","valueNumber":2}]}}`,
		triggersrepo.ServiceEvent:  `{"id":"ce","subject":"did:dimo:car","data":{"events":[{"name":"speed","timestamp":"2026-12-24T10:00:00Z"},{"name":"speed","timestamp":"2026-12-24T10:00:00.25Z"}]}}`,
	} {
		disp := newRecordingDispatcher(4)
		m := &MetricListener{
			webhookCache:     &staticCache{webhooks: []*webhookcache.Webhook{{Trigger: &models.Trigger{ID: "t", Status: triggersrepo.StatusEnabled, Service: service}}}},
			triggerEvaluator: &fireAllEvaluator{}, dispatcher: disp, maxFailureCount: 100,
		}
		ids := func() []string {
			handle := m.HandleSignalPayload
			if service == triggersrepo.ServiceEvent {
				handle = m.HandleEventPayload
			}
			require.NoError(t, handle(context.Background(), []byte(body)))
			var out []string
			for _, j := range disp.drain() {
				out = append(out, j.Payload.ID)
			}
			require.Len(t, out, 2, service)
			return out
		}
		first := ids()
		require.NotEqual(t, first[0], first[1], service)
		require.Equal(t, first, ids(), "the message delivered again: "+service)
	}
}
