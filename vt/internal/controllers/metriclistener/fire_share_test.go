package metriclistener

import (
	"context"
	"testing"

	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerevaluator"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookcache"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookdispatcher"
	"github.com/google/cel-go/cel"
	"github.com/stretchr/testify/require"
)

type hooksByMetric map[string][]*webhookcache.Webhook

func (h hooksByMetric) GetWebhooks(_, _, metric string) []*webhookcache.Webhook { return h[metric] }
func (hooksByMetric) ScheduleRefresh(context.Context)                           {}

// byOwner fires the webhooks of every owner but those with a result here.
type byOwner map[string]triggerevaluator.TriggerEvaluationResult

func (b byOwner) EvaluateSignalTrigger(_ context.Context, t *models.Trigger, _ cel.Program, _ bool, _ *triggerevaluator.SignalEvaluationData) (*triggerevaluator.TriggerEvaluationResult, error) {
	if r, ok := b[t.OwnerDid]; ok {
		return &r, nil
	}
	return &triggerevaluator.TriggerEvaluationResult{ShouldFire: true}, nil
}

func (b byOwner) EvaluateEventTrigger(context.Context, *models.Trigger, cel.Program, bool, *triggerevaluator.EventEvaluationData) (*triggerevaluator.TriggerEvaluationResult, error) {
	return &triggerevaluator.TriggerEvaluationResult{}, nil
}

// fullFor has no place for the calls of some owners.
type fullFor struct {
	*selectiveDispatcher
	owners map[string]bool
}

func (d fullFor) Enqueue(ctx context.Context, j webhookdispatcher.Job) error {
	_ = d.selectiveDispatcher.Enqueue(ctx, j)
	if d.owners[j.Trigger.OwnerDid] {
		return webhookdispatcher.ErrQueueFull
	}
	return nil
}

// A message with a call that finds no place is delivered again if that calls nobody
// else twice: whether they were called for the same signal or for another one in the
// message, and also on a replica that hasn't seen it. One who isn't called, for want
// of a grant or because its condition isn't met, doesn't count.
func TestOverShare_NoRedeliveryForOthers(t *testing.T) {
	t.Parallel()
	hook := func(owner string) *webhookcache.Webhook {
		return &webhookcache.Webhook{Trigger: &models.Trigger{ID: owner, OwnerDid: owner, Status: triggersrepo.StatusEnabled}}
	}
	slow, other, third := hook("slow"), hook("other"), hook("third")
	ownOther := &webhookcache.Webhook{Trigger: &models.Trigger{ID: "slow's other", OwnerDid: "slow", Status: triggersrepo.StatusDisabled}}
	for name, tc := range map[string]struct {
		hooks     hooksByMetric
		results   byOwner
		full      []string
		redeliver bool
	}{
		"alone":                         {hooksByMetric{"vss.speed": {slow}}, nil, []string{"slow"}, true},
		"alone, with two webhooks":      {hooksByMetric{"vss.speed": {slow, ownOther}}, nil, []string{"slow"}, true},
		"another on the same signal":    {hooksByMetric{"vss.speed": {slow, other}}, nil, []string{"slow"}, false},
		"another on another signal":     {hooksByMetric{"vss.speed": {other}, "vss.fuel": {slow}}, nil, []string{"slow"}, false},
		"another without a grant":       {hooksByMetric{"vss.speed": {slow, other}}, byOwner{"other": {PermissionDenied: true}}, []string{"slow"}, true},
		"another's condition isn't met": {hooksByMetric{"vss.speed": {slow}, "vss.fuel": {other}}, byOwner{"other": {ConditionNotMet: true}}, []string{"slow"}, true},
		"two without a place":           {hooksByMetric{"vss.speed": {slow, other}}, nil, []string{"slow", "other"}, true},
		"two, and a third called":       {hooksByMetric{"vss.speed": {slow, other, third}}, nil, []string{"slow", "other"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			disp := fullFor{&selectiveDispatcher{}, map[string]bool{}}
			for _, o := range tc.full {
				disp.owners[o] = true
			}
			calls := map[string]int{}
			for delivery := uint64(1); delivery <= 4; delivery++ { // each on another replica
				m := &MetricListener{webhookCache: tc.hooks, triggerEvaluator: tc.results, dispatcher: disp, maxFailureCount: 100, enqueued: newEnqueueDedup(100)}
				ctx := vtnats.WithMsgMeta(t.Context(), vtnats.MsgMeta{Stream: "S", StreamSeq: 1, NumDelivered: delivery})
				err := m.HandleSignalPayload(ctx, []byte(`{"id":"ce","subject":"did:dimo:car","data":{"signals":[
					{"name":"speed","timestamp":"2026-12-24T10:00:00Z","valueNumber":1},{"name":"fuel","timestamp":"2026-12-24T10:00:00Z","valueNumber":1}]}}`))
				if !tc.redeliver {
					require.NoError(t, err)
					break
				}
				require.ErrorIs(t, err, webhookdispatcher.ErrQueueFull)
			}
			for _, id := range disp.attempted() {
				calls[id]++
			}
			for owner, n := range calls {
				if !disp.owners[owner] {
					require.Equal(t, 1, n, owner)
				}
			}
		})
	}
}
