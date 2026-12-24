package metriclistener

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/vt/internal/config"
	"github.com/DIMO-Network/node-services/vt/internal/controllers/webhook"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerevaluator"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookcache"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookdispatcher"
	"github.com/google/cel-go/cel"
	"github.com/google/uuid"
)

// TriggerRepo is the listener's narrowed view of triggersrepo. The listener
// only deletes vehicle subscriptions when permissions are revoked; failure-
// count writes and reset live with the dispatcher post-Kafka deletion.
type TriggerRepo interface {
	DeleteVehicleSubscription(ctx context.Context, triggerID string, assetDid string) (int64, error)
}

type TriggerEvaluator interface {
	EvaluateSignalTrigger(ctx context.Context, trigger *models.Trigger, program cel.Program, referencesPrevious bool, signal *triggerevaluator.SignalEvaluationData) (*triggerevaluator.TriggerEvaluationResult, error)
	EvaluateEventTrigger(ctx context.Context, trigger *models.Trigger, program cel.Program, referencesPrevious bool, ev *triggerevaluator.EventEvaluationData) (*triggerevaluator.TriggerEvaluationResult, error)
}

type WebhookCache interface {
	GetWebhooks(vehicleDID string, service string, metricName string) []*webhookcache.Webhook
	ScheduleRefresh(ctx context.Context)
	InvalidateVehicleTrigger(assetDID, triggerID string)
}

// WebhookDispatcher is the sink for evaluated triggers. The production
// implementation lives in internal/services/webhookdispatcher and owns
// send + state + audit + failure-count bookkeeping.
type WebhookDispatcher interface {
	Enqueue(ctx context.Context, j webhookdispatcher.Job) error
}

// TriggerGate is the live, in-memory failure gate keyed by trigger ID (finding
// #3d). The dispatcher writes delivery failures to Postgres, which the cached
// webhook struct only reflects after the ~5-min refresh; this gate is updated
// by the dispatcher in real time so ShouldAttemptWebhook stops enqueueing a
// dead target within seconds. nil disables the live gate (falls back to the
// cached failure count alone).
type TriggerGate interface {
	Tripped(triggerID string) bool
}

// MetricListener parses inbound CloudEvent payloads, runs each matching
// trigger's CEL condition against the per-vehicle state snapshot, and hands
// firing triggers off to the dispatcher.
//
// Post-Kafka rip the listener owns only evaluation; delivery, state, audit,
// and circuit-breaker live in webhookdispatcher.Dispatcher. The dispatcher
// is required - inline delivery has been removed because it duplicated
// every responsibility the dispatcher already owned.
type MetricListener struct {
	webhookCache     WebhookCache
	repo             TriggerRepo
	triggerEvaluator TriggerEvaluator
	dispatcher       WebhookDispatcher
	triggerGate      TriggerGate
	maxFailureCount  int
	// enqueued marks (stream message, trigger) pairs that were done with, fired
	// or not, ON A FANOUT THAT ENDED IN A BACKPRESSURE NAK, so the redelivery
	// of that message runs only the webhooks that failed (scale review #6). Fully-ACK'd fanouts
	// never write marks - no redelivery will ever read them (adversarial
	// review F3). nil (tests) disables the dedup — enqueueDedup methods are
	// nil-safe.
	enqueued *enqueueDedup
}

// NewMetricsListener constructs a listener wired to the supplied dispatcher.
// The dispatcher may be nil in unit tests that don't exercise the fire path;
// fanoutAndFire short-circuits when no webhook subscribers match. gate may be
// nil to fall back to the cached failure count alone.
func NewMetricsListener(wc WebhookCache,
	repo TriggerRepo,
	triggerEvaluator TriggerEvaluator,
	dispatcher WebhookDispatcher,
	gate TriggerGate,
	settings *config.Settings,
) *MetricListener {
	failureCount := int(settings.MaxWebhookFailureCount)
	if failureCount < 1 {
		failureCount = 1
	}
	return &MetricListener{
		webhookCache:     wc,
		repo:             repo,
		triggerEvaluator: triggerEvaluator,
		dispatcher:       dispatcher,
		triggerGate:      gate,
		maxFailureCount:  failureCount,
		enqueued:         newEnqueueDedup(defaultEnqueueDedupSize),
	}
}

// handleTriggeredWebhook is the post-eval hand-off: the circuit-breaker
// check stays here so we never enqueue work for disabled/failed triggers,
// then we Enqueue. ErrQueueFull bubbles back to the JetStream handler which
// nak's it with the long backpressure delay. historyReferenced flags whether
// the signal_history baseline write has any reader on this metric (see
// anyReferencesPrevious).
func (m *MetricListener) handleTriggeredWebhook(ctx context.Context, trigger *models.Trigger, metricData []byte, payload *cloudevent.CloudEvent[webhook.WebhookPayload], historyReferenced bool, stillAllowed func(context.Context) (bool, error)) error {
	if !m.ShouldAttemptWebhook(trigger) {
		return nil
	}
	if m.dispatcher == nil {
		// Test mode: no dispatcher wired. Silently swallow so tests that
		// exercise only the eval path don't have to thread a mock through.
		return nil
	}
	if err := m.dispatcher.Enqueue(ctx, webhookdispatcher.Job{
		Trigger:           trigger,
		Payload:           payload,
		Snapshot:          metricData,
		MetricName:        trigger.MetricName,
		VehicleDID:        payload.Data.AssetDID,
		HistoryReferenced: historyReferenced,
		Recheck: func(ctx context.Context) (*models.Trigger, error) {
			return m.recheck(ctx, trigger, payload.Data.AssetDID, stillAllowed)
		},
	}); err != nil {
		return err
	}
	return nil
}

// recheck returns the webhook as it is now for a call that had to wait, or nil if
// the call isn't to be made any more: the webhook was switched off or deleted, or
// the vehicle unsubscribed, or its data is not the owner's to have.
func (m *MetricListener) recheck(ctx context.Context, trigger *models.Trigger, vehicleDID string, stillAllowed func(context.Context) (bool, error)) (*models.Trigger, error) {
	now := m.webhookCache.GetWebhooks(vehicleDID, trigger.Service, trigger.MetricName)
	i := slices.IndexFunc(now, func(wh *webhookcache.Webhook) bool { return wh.Trigger.ID == trigger.ID })
	if i < 0 {
		return nil, nil
	}
	if stillAllowed != nil {
		if ok, err := stillAllowed(ctx); !ok || err != nil {
			return nil, err
		}
	}
	return now[i].Trigger, nil
}

// createWebhookPayload creates a standardized webhook payload. The CloudEvent
// ID is derived deterministically from (triggerID, sourceID, at) so receivers
// can dedup across JetStream redelivery: the same source signal/event
// re-evaluated by another replica produces the same webhook ID. at is the
// reading's own timestamp, which tells the readings of one message apart: they
// share its CloudEvent ID. Falls back to a random UUID when sourceID is empty
// (defensive; the call sites all pass a CloudEvent ID from the inbound payload).
func (m *MetricListener) createWebhookPayload(trigger *models.Trigger, assetDid string, sourceID string, at time.Time) *cloudevent.CloudEvent[webhook.WebhookPayload] {
	id := webhookID(trigger.ID, sourceID, at)
	payload := &cloudevent.CloudEvent[webhook.WebhookPayload]{
		CloudEventHeader: cloudevent.CloudEventHeader{
			ID: id,
			// Source is hardcoded today. The right value is the 0x address
			// of the DIMO storage node that emitted the signal/event we
			// fired on - that's the only identity that lets receivers
			// verify CloudEvent provenance. Blocked on storage-node
			// identity being available to the evaluator at runtime; tracked
			// in PROD_HARDENING_V2.md item P. Until that lands, "vehicle-
			// triggers-api" stamps the dispatcher service identity, which
			// is at least stable.
			Source:          "vt",
			Subject:         assetDid,
			Time:            time.Now().UTC(),
			DataContentType: "application/json",
			DataVersion:     trigger.Service + "/v1.0",
			Type:            "dimo.trigger",
			SpecVersion:     "1.0",
		},
		Data: webhook.WebhookPayload{
			Service:     trigger.Service,
			MetricName:  trigger.MetricName,
			WebhookID:   trigger.ID,
			WebhookName: trigger.DisplayName,
			AssetDID:    assetDid,
			Condition:   trigger.Condition,
		},
	}
	return payload
}

// webhookID returns a deterministic CloudEvent ID for a fire. The output is
// stable across JetStream redelivery so receivers can deduplicate.
func webhookID(triggerID, sourceID string, at time.Time) string {
	if sourceID == "" {
		return uuid.New().String()
	}
	sum := sha256.Sum256([]byte(triggerID + "|" + sourceID + "|" + at.UTC().Format(time.RFC3339Nano)))
	return hex.EncodeToString(sum[:16]) // 128 bits is plenty for collision-safe dedup
}

// ShouldAttemptWebhook is the circuit-breaker check: skip enqueue when the
// trigger is disabled, deleted, at the (cached) failure threshold, or tripped
// in the live gate.
//
// The cached trigger.FailureCount lags: the dispatcher writes failures to
// Postgres and this struct only refreshes every ~5 min, so on its own a dead
// target keeps getting enqueued for minutes. The live gate (finding #3d),
// updated by the dispatcher on every delivery outcome, closes that window to
// the breaker cooldown.
func (m *MetricListener) ShouldAttemptWebhook(trigger *models.Trigger) bool {
	if trigger.Status != triggersrepo.StatusEnabled {
		return false
	}
	if trigger.FailureCount >= m.maxFailureCount {
		return false
	}
	if m.triggerGate != nil && m.triggerGate.Tripped(trigger.ID) {
		return false
	}
	return true
}
