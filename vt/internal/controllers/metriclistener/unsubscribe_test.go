package metriclistener

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/celcondition"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerevaluator"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookcache"
	"github.com/stretchr/testify/require"
)

type subscriptions struct {
	mu   sync.Mutex
	gone map[string]bool
}

func (s *subscriptions) DeleteVehicleSubscription(_ context.Context, triggerID, _ string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gone[triggerID] = true
	return 1, nil
}

type onlyOwner string

func (o onlyOwner) Check(_ context.Context, owner, _ string, _ []string, _ time.Time) (access.Decision, error) {
	if owner == string(o) {
		return access.Allowed, nil
	}
	return access.Denied, nil
}

// An owner whose grant is gone sees the vehicle leave all of its webhooks on the
// signal, and can't tell from which ones are left what the reading was.
func TestUnsubscribe_SaysNothingAboutTheReading(t *testing.T) {
	t.Parallel()
	hook := func(id, owner, condition string) *webhookcache.Webhook {
		c, err := celcondition.Prepare(triggersrepo.ServiceSignal, condition, "float64")
		require.NoError(t, err)
		return &webhookcache.Webhook{Program: c.Program, Trigger: &models.Trigger{ID: id, OwnerDid: owner, Service: triggersrepo.ServiceSignal, Status: triggersrepo.StatusEnabled, MetricName: "vss.speed"}}
	}
	repo := &subscriptions{gone: map[string]bool{}}
	m := &MetricListener{
		webhookCache: &staticCache{webhooks: []*webhookcache.Webhook{
			hook("over50", "former", "valueNumber > 50"), hook("over100", "former", "valueNumber > 100"), hook("other", "current", "valueNumber > 100")}},
		repo: repo, dispatcher: newRecordingDispatcher(4), maxFailureCount: 100,
		triggerEvaluator: triggerevaluator.NewTriggerEvaluator(onlyOwner("current")),
	}
	send := func(speed string) {
		require.NoError(t, m.HandleSignalPayload(t.Context(), []byte(`{"id":"ce","subject":"did:dimo:car","data":{"signals":[{"name":"speed","timestamp":"2026-12-24T10:00:00Z","valueNumber":`+speed+`}]}}`)))
	}
	send("20")
	require.Empty(t, repo.gone)
	send("70")
	require.Equal(t, map[string]bool{"over50": true, "over100": true}, repo.gone)
}
