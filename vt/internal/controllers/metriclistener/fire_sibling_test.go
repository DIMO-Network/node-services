package metriclistener

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/celcondition"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerevaluator"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerstate"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookcache"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookdispatcher"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// oneOwnerDown gives ownerB no answer while down, and everyone else a grant.
type oneOwnerDown struct{ down bool }

func (a *oneOwnerDown) Check(_ context.Context, owner, _ string, _ []string, _ time.Time) (access.Decision, error) {
	if a.down && owner == "ownerB" {
		return access.Denied, fmt.Errorf("%w: %w", access.ErrUnavailable, vtnats.ErrUpstream)
	}
	return access.Allowed, nil
}

// deliveringDispatcher records each fire as delivered, which is what moves the
// baseline transition conditions compare with.
type deliveringDispatcher struct {
	state *triggerstate.InMemoryStore
	mu    sync.Mutex
	jobs  []webhookdispatcher.Job
	sent  []string
}

func (d *deliveringDispatcher) Enqueue(_ context.Context, j webhookdispatcher.Job) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.jobs = append(d.jobs, j)
	return nil
}

func (d *deliveringDispatcher) deliver(t *testing.T) {
	t.Helper()
	for _, j := range d.jobs {
		d.sent = append(d.sent, fmt.Sprintf("%s=%v", j.Trigger.ID, j.Payload.Data.Signal.Value))
		require.NoError(t, d.state.RecordFire(t.Context(), j.Trigger.ID, j.MetricName, j.VehicleDID, time.Now(), j.Snapshot, j.Snapshot))
	}
	d.jobs = nil
}

// B's check failing brings the message back, after a later reading. A, which was
// done with it, is not asked again: the old reading would look to it like a
// change back.
func TestRedeliveryRunsOnlyTheWebhooksThatFailed(t *testing.T) {
	for name, condition := range map[string]string{"transition": "valueNumber != previousValueNumber", "threshold": "valueNumber >= 0"} {
		t.Run(name, func(t *testing.T) {
			state, checks := triggerstate.NewInMemory(), &oneOwnerDown{down: true}
			disp := &deliveringDispatcher{state: state}
			hook := func(id, owner, condition string) *webhookcache.Webhook {
				c, err := celcondition.Prepare(triggersrepo.ServiceSignal, condition, "float64")
				require.NoError(t, err)
				return &webhookcache.Webhook{Program: c.Program, ReferencesPrevious: c.ReferencesPrevious, Trigger: &models.Trigger{
					ID: id, OwnerDid: owner, Service: triggersrepo.ServiceSignal, Condition: condition, Status: triggersrepo.StatusEnabled, MetricName: "vss.isIgnitionOn",
				}}
			}
			m := &MetricListener{
				webhookCache: &staticCache{webhooks: []*webhookcache.Webhook{hook("A", "ownerA", condition), hook("B", "ownerB", "valueNumber >= 0")}},
				dispatcher:   disp, maxFailureCount: 100, enqueued: newEnqueueDedup(0),
				triggerEvaluator: triggerevaluator.NewTriggerEvaluator(checks).WithStateStore(state),
			}
			t0 := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
			send := func(seq, delivery uint64, at time.Time, value int) ([]string, error) {
				disp.sent = nil
				ctx := vtnats.WithMsgMeta(t.Context(), vtnats.MsgMeta{Stream: "S", StreamSeq: seq, NumDelivered: delivery})
				err := m.HandleSignalPayload(ctx, fmt.Appendf(nil, `{"id":"ce%d","subject":"did:dimo:car","source":"s","data":{"signals":[{"name":"isIgnitionOn","timestamp":%q,"valueNumber":%d}]}}`,
					seq, at.Format(time.RFC3339), value))
				disp.deliver(t)
				return disp.sent, err
			}
			first, err := send(1, 1, t0, 0)
			require.ErrorIs(t, err, vtnats.ErrUpstream)
			assert.NotContains(t, first, "B=0")
			checks.down = false
			later, err := send(2, 1, t0.Add(10*time.Second), 1)
			require.NoError(t, err)
			assert.ElementsMatch(t, []string{"A=1", "B=1"}, later)
			again, err := send(1, 2, t0, 0)
			require.NoError(t, err)
			assert.Equal(t, []string{"B=0"}, again)
		})
	}
}
