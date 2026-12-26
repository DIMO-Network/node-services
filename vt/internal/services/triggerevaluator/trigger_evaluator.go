package triggerevaluator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/DIMO-Network/node-services/vt/internal/access"
	"github.com/DIMO-Network/node-services/vt/internal/celcondition"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerstate"
	"github.com/DIMO-Network/node-services/vt/internal/signals"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/google/cel-go/cel"
	"github.com/rs/zerolog"
)

// SignalEvaluationData is a struct that contains the data needed to evaluate a signal trigger.
type SignalEvaluationData struct {
	Signal     vss.Signal
	VehicleDID string
	Def        signals.SignalDefinition
	RawData    json.RawMessage
	// PrevLoader memoizes the previous-signal (signal_history) KV read across
	// every webhook evaluated for this ONE inbound message. The listener
	// creates a fresh loader per message; nil (tests, callers without a
	// fanout) falls back to a per-call read. See PreviousSignalLoader.
	PrevLoader *PreviousSignalLoader
}

// PreviousSignalLoader is a per-message, single-flight memo for the
// signal_history KV read (scale review #5). Within one inbound message's
// fanout every transition trigger of an owner on the same (vehicle, metric) reads the
// SAME signal_history key — the fanout shares one SignalEvaluationData, and
// all webhooks in a dispatch bucket share the vehicle and metric by
// construction (the webhook cache buckets by service:metricName). Without the
// memo, N transition webhooks cost N identical KV round-trips to the bucket's
// raft leader per sample.
//
// Scope is strictly one message's fanout: the loader lives on the
// SignalEvaluationData and dies with it. It must NEVER become a cross-message
// cache — RecordFire on another replica can update the baseline between
// messages, and a longer-lived memo would evaluate transitions against a
// stale previous value.
type PreviousSignalLoader struct {
	mu      sync.Mutex
	byOwner map[string]func() vss.Signal
}

// Load returns the owner's memoized previous signal, invoking fetch exactly once
// for each owner across all concurrent callers (fanoutAndFire evaluates webhooks
// in an errgroup; sync.OnceValue gives the single-flight guarantee).
func (l *PreviousSignalLoader) Load(owner string, fetch func() vss.Signal) vss.Signal {
	l.mu.Lock()
	load := l.byOwner[owner]
	if load == nil {
		if l.byOwner == nil {
			l.byOwner = map[string]func() vss.Signal{}
		}
		load = sync.OnceValue(fetch)
		l.byOwner[owner] = load
	}
	l.mu.Unlock()
	return load()
}

// EventEvaluationData is a struct that contains the data needed to evaluate an event trigger.
type EventEvaluationData struct {
	Event      vss.Event
	VehicleDID string
	RawData    json.RawMessage
}

// StateStore is the evaluator's read-only view of the NATS KV state buckets.
// LastFire drives the cooldown check; LastMetric drives the previousValue input
// on the signal path (triggerstate.SignalMetric) and the per-trigger previousEvent
// input (triggerstate.EventMetric).
// A nil store, a miss, or a transport error all degrade to "no prior data"
// so evaluation never blocks on NATS - the cost is one redundant fire when
// state is unavailable, which is acceptable given at-least-once delivery.
type StateStore interface {
	LastFire(ctx context.Context, triggerID string, vehicleDID string) (triggerstate.Record, bool, error)
	LastMetric(ctx context.Context, vehicleDID string, metricName string) (triggerstate.MetricRecord, bool, error)
}

// TriggerEvaluator handles trigger condition evaluation and related logic
type TriggerEvaluator struct {
	access AccessChecker
	// under is access when it can also check under one delegation, which a
	// webhook subscribed to a tag takes.
	under UnderChecker
	state StateStore
}

type TriggerEvaluationResult struct {
	ShouldFire     bool
	CoolDownNotMet bool
	// PermissionDenied: no grant gives the webhook's owner this data of the
	// vehicle.
	PermissionDenied bool
	// NotCovered: the owner holds a grant, but it does not cover this data
	// point: its timestamp is outside the times the grant covers, or somebody
	// else holds the vehicle exclusively for now.
	//
	// In both cases nothing is sent and the subscription stays, the vehicle's own
	// or the tag's: a grant may cover later data.
	NotCovered      bool
	ConditionNotMet bool
	// StillAllowed asks again whether the owner may be sent the data, for a call
	// that had to wait. Set with ShouldFire.
	StillAllowed func(ctx context.Context) (bool, error)
}

// AccessChecker says whether owner may be sent vehicle's data timestamped at,
// which takes every one of abilities. An error means there was no answer and
// is never a denial.
type AccessChecker interface {
	Check(ctx context.Context, owner, vehicleDID string, abilities []string, at time.Time) (access.Decision, error)
}

// UnderChecker is AccessChecker's question under the one delegation at uri:
// whether that grant gives owner the data, whatever else owner holds
// (access.Checker.CheckUnder).
type UnderChecker interface {
	CheckUnder(ctx context.Context, uri, owner, vehicleDID string, abilities []string, at time.Time) (access.Decision, error)
}

// NewTriggerEvaluator creates a new TriggerEvaluator. State is required for
// production wiring; tests can pass nil to exercise the zero-previous-value
// path. The DB-backed previousValue / cooldown fallback was removed - all
// state lives in NATS now (see internal/services/triggerstate).
func NewTriggerEvaluator(a AccessChecker) *TriggerEvaluator {
	under, _ := a.(UnderChecker)
	return &TriggerEvaluator{access: a, under: under}
}

// WithStateStore returns a copy of the evaluator wired to a state store.
func (t *TriggerEvaluator) WithStateStore(s StateStore) *TriggerEvaluator {
	cp := *t
	cp.state = s
	return &cp
}

// EvaluateSignalTrigger evaluates a signal trigger and returns whether it should fire.
//
// Order matters under load. The CEL condition is pure CPU and short-circuits
// the overwhelmingly common case - a threshold that is almost never true -
// before we spend any NATS-KV round trip or the org host call. So we run
// CEL first and only pay for the permission check and the cooldown KV read once
// the condition actually matches. The fire decision is unchanged: it still
// requires condition AND permission AND cooldown; only the short-circuit order
// and the skip of an unreferenced previous-signal read differ.
//
// referencesPrevious is the compile-time flag from the webhook cache: when the
// program never reads a previous* variable, the signal_history KV read is not
// an input to the decision, so we skip it and evaluate against a zero previous
// signal (identical to a first-time-fire / KV-miss).
func (t *TriggerEvaluator) EvaluateSignalTrigger(ctx context.Context, trigger *models.Trigger, program cel.Program, referencesPrevious bool, signal *SignalEvaluationData) (*TriggerEvaluationResult, error) {
	return t.EvaluateSignalTriggerUnder(ctx, "", trigger, program, referencesPrevious, signal)
}

// EvaluateSignalTriggerUnder is EvaluateSignalTrigger for a webhook that
// covers the vehicle through a tag: grant is the delegation its owner holds
// over the tag, and the owner may be sent the reading only if that grant gives
// it. With any grant counting, an owner who holds another over a vehicle
// outside the tag would be sent the tag's webhook for it. An empty grant is
// the vehicle's own subscription, where any grant counts.
func (t *TriggerEvaluator) EvaluateSignalTriggerUnder(ctx context.Context, grant string, trigger *models.Trigger, program cel.Program, referencesPrevious bool, signal *SignalEvaluationData) (*TriggerEvaluationResult, error) {
	// Previous signal for CEL transition conditions: the snapshot from the
	// most recent fire of any of the owner's triggers on this (vehicle, metric), from the
	// signal_history KV bucket. Only read it when the compiled condition
	// actually references a previous* variable; otherwise a zero-valued
	// previousSignal produces the same result and costs no round trip.
	var previousSignal vss.Signal
	if referencesPrevious {
		if signal.PrevLoader != nil {
			// Memoized per-message: the first transition webhook in the
			// fanout pays the KV round-trip, siblings reuse the result. The
			// closure's (vehicle, metric) is safe to capture from THIS
			// trigger because every webhook sharing the eval data shares the
			// metric (webhook-cache buckets are keyed service:metricName).
			previousSignal = signal.PrevLoader.Load(trigger.OwnerDid, func() vss.Signal {
				return t.lookupPreviousSignal(ctx, trigger.OwnerDid, signal.VehicleDID, trigger.MetricName)
			})
		} else {
			previousSignal = t.lookupPreviousSignal(ctx, trigger.OwnerDid, signal.VehicleDID, trigger.MetricName)
		}
	}

	conditionMet, err := celcondition.EvaluateSignalCondition(program, &signal.Signal, &previousSignal, signal.Def.ValueType)
	if err != nil {
		return nil, richerrors.Error{
			Code:        http.StatusInternalServerError,
			Err:         err,
			ExternalMsg: "failed to evaluate CEL condition for signal trigger",
		}
	}
	if !conditionMet {
		return &TriggerEvaluationResult{
			ShouldFire:      false,
			ConditionNotMet: true,
		}, nil
	}

	// Condition matched: now it's worth the permission check. The owner must
	// be allowed this reading, so the check is against the reading's own
	// timestamp, not the time it arrived.
	decision, err := t.check(ctx, grant, trigger.OwnerDid, signal.VehicleDID, signal.Def.Permissions, signal.Signal.Data.Timestamp)
	if err != nil {
		return nil, richerrors.Error{
			Code:        http.StatusInternalServerError,
			Err:         err,
			ExternalMsg: "failed to check permissions for signal trigger",
		}
	}
	if res := refusal(decision); res != nil {
		return res, nil
	}

	// ...and the cooldown KV read.
	lastFired := t.lookupLastFireTime(ctx, trigger.ID, signal.VehicleDID)
	cooldownPassed, err := t.checkCooldown(trigger, lastFired)
	if err != nil {
		return nil, richerrors.Error{
			Code:        http.StatusInternalServerError,
			Err:         err,
			ExternalMsg: "failed to check cooldown",
		}
	}
	if !cooldownPassed {
		return &TriggerEvaluationResult{
			ShouldFire:     false,
			CoolDownNotMet: true,
		}, nil
	}

	return &TriggerEvaluationResult{
		ShouldFire:   true,
		StillAllowed: t.stillAllowed(grant, trigger.OwnerDid, signal.VehicleDID, signal.Def.Permissions, signal.Signal.Data.Timestamp),
	}, nil
}

// EvaluateEventTrigger evaluates an event trigger and returns whether it should fire.
//
// Same CEL-first ordering as EvaluateSignalTrigger: a transition condition
// (referencesPrevious) reads this trigger's last event from signal_history up
// front to feed CEL, any other is evaluated against a zero previous event with
// no KV read, and trigger_state is read for the cooldown only once the
// condition matches.
func (t *TriggerEvaluator) EvaluateEventTrigger(ctx context.Context, trigger *models.Trigger, program cel.Program, referencesPrevious bool, ev *EventEvaluationData) (*TriggerEvaluationResult, error) {
	return t.EvaluateEventTriggerUnder(ctx, "", trigger, program, referencesPrevious, ev)
}

// EvaluateEventTriggerUnder is EvaluateEventTrigger under the grant of a tag
// subscription, as EvaluateSignalTriggerUnder is for a signal.
func (t *TriggerEvaluator) EvaluateEventTriggerUnder(ctx context.Context, grant string, trigger *models.Trigger, program cel.Program, referencesPrevious bool, ev *EventEvaluationData) (*TriggerEvaluationResult, error) {
	var previousEvent vss.Event
	if referencesPrevious {
		previousEvent = t.lookupPreviousEvent(ctx, trigger.ID, ev.VehicleDID)
	}

	conditionMet, err := celcondition.EvaluateEventCondition(program, &ev.Event, &previousEvent)
	if err != nil {
		return nil, richerrors.Error{
			Code:        http.StatusInternalServerError,
			Err:         err,
			ExternalMsg: "failed to evaluate CEL condition for event trigger",
		}
	}
	if !conditionMet {
		return &TriggerEvaluationResult{
			ShouldFire:      false,
			ConditionNotMet: true,
		}, nil
	}

	decision, err := t.check(ctx, grant, trigger.OwnerDid, ev.VehicleDID, signals.DefaultPermissions, ev.Event.Data.Timestamp)
	if err != nil {
		return nil, richerrors.Error{
			Code:        http.StatusInternalServerError,
			Err:         err,
			ExternalMsg: "failed to check permissions for event trigger",
		}
	}
	if res := refusal(decision); res != nil {
		return res, nil
	}

	lastFired := t.lookupLastFireTime(ctx, trigger.ID, ev.VehicleDID)
	cooldownPassed, err := t.checkCooldown(trigger, lastFired)
	if err != nil {
		return nil, richerrors.Error{
			Code:        http.StatusInternalServerError,
			Err:         err,
			ExternalMsg: "failed to check cooldown for event trigger",
		}
	}
	if !cooldownPassed {
		return &TriggerEvaluationResult{
			ShouldFire:     false,
			CoolDownNotMet: true,
		}, nil
	}

	return &TriggerEvaluationResult{
		ShouldFire:   true,
		StillAllowed: t.stillAllowed(grant, trigger.OwnerDid, ev.VehicleDID, signals.DefaultPermissions, ev.Event.Data.Timestamp),
	}, nil
}

func (t *TriggerEvaluator) stillAllowed(grant, owner, vehicle string, abilities []string, at time.Time) func(context.Context) (bool, error) {
	return func(ctx context.Context) (bool, error) {
		decision, err := t.check(ctx, grant, owner, vehicle, abilities, at)
		return decision == access.Allowed, err
	}
}

// check asks whether owner may be sent vehicle's data timestamped at: under
// grant alone when there is one, and under any grant otherwise.
func (t *TriggerEvaluator) check(ctx context.Context, grant, owner, vehicle string, abilities []string, at time.Time) (access.Decision, error) {
	if grant == "" {
		return t.access.Check(ctx, owner, vehicle, abilities, at)
	}
	if t.under == nil {
		// Never the any-grant question in its place: it would answer for more.
		return access.Denied, fmt.Errorf("%w: nothing here checks under one delegation", access.ErrUnavailable)
	}
	return t.under.CheckUnder(ctx, grant, owner, vehicle, abilities, at)
}

// refusal turns an access decision into the result that stops an evaluation,
// or nil when the owner may be sent the data.
func refusal(d access.Decision) *TriggerEvaluationResult {
	switch d {
	case access.Allowed:
		return nil
	case access.Outside:
		return &TriggerEvaluationResult{NotCovered: true}
	default:
		return &TriggerEvaluationResult{PermissionDenied: true}
	}
}

// checkCooldown checks if the cooldown period has passed since the last trigger.
func (e *TriggerEvaluator) checkCooldown(t *models.Trigger, lastTriggeredAt time.Time) (bool, error) {
	if lastTriggeredAt.IsZero() {
		return true, nil
	}
	cooldown := time.Duration(t.CooldownPeriod) * time.Second
	return time.Since(lastTriggeredAt) >= cooldown, nil
}

// lookupLastFireTime returns the last fire timestamp from the trigger_state
// KV bucket. Errors and misses both return zero time so evaluation proceeds
// (matching first-time behavior).
func (t *TriggerEvaluator) lookupLastFireTime(ctx context.Context, triggerID string, vehicleDID string) time.Time {
	if t.state == nil {
		return time.Time{}
	}
	rec, ok, _ := t.state.LastFire(ctx, triggerID, vehicleDID)
	if !ok {
		return time.Time{}
	}
	return rec.LastFiredAt
}

// lookupPreviousSignal returns the most recent signal payload that any of the
// owner's triggers sent for this (vehicle, metric). Used as the previousValue input for
// transition CEL conditions like `valueNumber != previousValue`. Errors and
// misses return a zero-valued Signal; decode errors bump a metric so silent
// corruption is observable.
func (t *TriggerEvaluator) lookupPreviousSignal(ctx context.Context, owner, vehicleDID, metricName string) vss.Signal {
	return lookupPrevious[vss.Signal](ctx, t.state, vehicleDID, triggerstate.SignalMetric(owner, metricName))
}

// lookupPreviousEvent returns the last event this trigger sent for this
// vehicle.
func (t *TriggerEvaluator) lookupPreviousEvent(ctx context.Context, triggerID string, vehicleDID string) vss.Event {
	return lookupPrevious[vss.Event](ctx, t.state, vehicleDID, triggerstate.EventMetric(triggerID))
}

func lookupPrevious[T any](ctx context.Context, state StateStore, vehicleDID, metricName string) (prev T) {
	if state == nil {
		return prev
	}
	rec, ok, _ := state.LastMetric(ctx, vehicleDID, metricName)
	if !ok || len(rec.LastSnapshot) == 0 {
		return prev
	}
	if err := json.Unmarshal(rec.LastSnapshot, &prev); err != nil {
		if preview := triggerstate.MetricsDecodeErrorWithSample("signal_history", rec.LastSnapshot, 100); preview != "" {
			zerolog.Ctx(ctx).Warn().Err(err).Str("bucket", "signal_history").Str("preview", preview).Msg("kv decode error sample")
		}
		var none T
		return none
	}
	return prev
}
