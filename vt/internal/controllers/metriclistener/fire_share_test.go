package metriclistener

import (
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookcache"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookdispatcher"
	"github.com/stretchr/testify/require"
)

// The message of a reading for which one owner has no place left comes back if
// that is all it is for, and not if it would send another owner's again.
func TestOverShare_NoRedeliveryForOthers(t *testing.T) {
	t.Parallel()
	for other, wantErr := range map[string]bool{"slow": true, "other": false} {
		disp := &selectiveDispatcher{failID: "B", failErr: webhookdispatcher.ErrQueueFull}
		m := &MetricListener{
			webhookCache: &staticCache{webhooks: []*webhookcache.Webhook{
				{Trigger: &models.Trigger{ID: "A", OwnerDid: other, Status: triggersrepo.StatusEnabled}},
				{Trigger: &models.Trigger{ID: "B", OwnerDid: "slow", Status: triggersrepo.StatusEnabled}},
			}},
			triggerEvaluator: &fireAllEvaluator{}, dispatcher: disp, maxFailureCount: 100,
		}
		err := m.HandleSignalPayload(t.Context(), []byte(`{"id":"ce","subject":"did:dimo:car","data":{"signals":[{"name":"speed","timestamp":"2026-12-24T10:00:00Z","valueNumber":1}]}}`))
		if wantErr {
			require.ErrorIs(t, err, webhookdispatcher.ErrQueueFull)
		} else {
			require.NoError(t, err)
		}
	}
}
