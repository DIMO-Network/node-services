package e2e_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/celcondition"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerevaluator"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerstate"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookdispatcher"
	nc "github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
)

type everybodyMay struct{}

func (everybodyMay) Check(context.Context, string, string, []string, time.Time) (access.Decision, error) {
	return access.Allowed, nil
}

type deliversAll struct{}

func (deliversAll) SendWebhookBody(context.Context, *models.Trigger, []byte) error { return nil }

// An event webhook compares an event with the last one that it sent itself, across
// replicas. That event is in the bucket that forgets after days, and not in the one
// that remembers a cooldown for months.
func TestPreviousEventIsKeptApart(t *testing.T) {
	t.Parallel()
	server := setupMockNATSServer(t)
	t.Cleanup(func() { _ = server.Close() })
	conn, err := nc.Connect(server.URL())
	require.NoError(t, err)
	t.Cleanup(conn.Close)
	js, err := jetstream.New(conn)
	require.NoError(t, err)
	bucket := func(name string) jetstream.KeyValue {
		kv, err := js.CreateOrUpdateKeyValue(t.Context(), jetstream.KeyValueConfig{Bucket: name + time.Now().Format("150405000"), TTL: time.Minute})
		require.NoError(t, err)
		return kv
	}
	state, history := bucket("prev_state_"), bucket("prev_hist_")

	const car = "did:dimo:veh42"
	condition, err := celcondition.Prepare(triggersrepo.ServiceEvent, "metadata != previousMetadata", "")
	require.NoError(t, err)
	hook := func(id string) *models.Trigger {
		return &models.Trigger{ID: id, Service: triggersrepo.ServiceEvent, MetricName: "HarshBraking", Status: triggersrepo.StatusEnabled}
	}
	send := func(id, metadata string) bool {
		store := triggerstate.New(state, history) // as another replica
		ev := vss.Event{Data: vss.EventData{Name: "HarshBraking", Metadata: metadata, Timestamp: time.Now()}}
		res, err := triggerevaluator.NewTriggerEvaluator(everybodyMay{}).WithStateStore(store).EvaluateEventTrigger(t.Context(), hook(id), condition.Program,
			condition.ReferencesPrevious, &triggerevaluator.EventEvaluationData{Event: ev, VehicleDID: car})
		require.NoError(t, err)
		if res.ShouldFire {
			snapshot, err := json.Marshal(ev)
			require.NoError(t, err)
			d := webhookdispatcher.New(webhookdispatcher.Config{QueueSize: 1, MaxFailureCount: 5}, deliversAll{}, store, nil, nil, zerolog.Nop())
			require.NoError(t, d.Enqueue(t.Context(), webhookdispatcher.Job{Trigger: hook(id), Snapshot: snapshot, MetricName: "HarshBraking", VehicleDID: car,
				HistoryReferenced: condition.ReferencesPrevious}))
		}
		return res.ShouldFire
	}
	require.True(t, send("a", "left lane"))
	require.False(t, send("a", "left lane"))
	require.True(t, send("b", "left lane"), "another webhook hasn't sent it")
	require.True(t, send("a", "right lane"))
	require.False(t, send("a", "right lane"))

	entry, err := state.Get(t.Context(), triggerstate.TriggerKey("a", car))
	require.NoError(t, err)
	require.NotContains(t, string(entry.Value()), "lane")
	entry, err = history.Get(t.Context(), triggerstate.MetricKey(car, triggerstate.EventMetric("a")))
	require.NoError(t, err)
	require.Contains(t, string(entry.Value()), "right lane")
}
