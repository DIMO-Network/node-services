package metriclistener

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/vt/internal/controllers/webhook"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerevaluator"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookcache"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhookdispatcher"
	"github.com/google/cel-go/cel"
	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"
)

// fanoutLimit caps concurrent CEL evaluations per inbound message. Above this
// a single noisy vehicle could spawn thousands of goroutines deep into the
// trigger evaluator + permissions cache; the cache itself is thread-safe but
// the goroutine churn becomes the bottleneck.
const fanoutLimit = 100

// payloadBuilder turns an evaluation result into the outbound CloudEvent
// payload. Returning an error keeps the err-trace contract: a builder failure
// (unsupported signal type, etc.) surfaces as a per-webhook failure rather
// than poisoning the whole inbound message.
type payloadBuilder[E any] func(trigger *models.Trigger, eval *E) (*cloudevent.CloudEvent[webhook.WebhookPayload], error)

// triggerEvalFn is the per-type evaluator wired to TriggerEvaluator. Signal
// and event paths differ in input type but produce the same Result. The
// referencesPrevious flag comes from the compiled webhook and lets the
// evaluator skip the previous-snapshot KV read for non-transition conditions.
// grant is the webhook's delegation over the tag it covers the vehicle through,
// if it does so through one.
type triggerEvalFn[E any] func(ctx context.Context, grant string, trigger *models.Trigger, program cel.Program, referencesPrevious bool, eval *E) (*triggerevaluator.TriggerEvaluationResult, error)

// fanoutAndFire runs eval + post-check + fire across every webhook for the
// inbound message. Shared by the signal and event paths because the eval ->
// permission-denied -> fire flow is identical once the per-type evaluation
// data is built.
//
// The inner goroutines always return nil - one bad webhook should never
// poison the whole fanout, and even backpressure must not cancel the
// errgroup (see below). The only non-nil return is a collected backpressure
// error, surfaced after every webhook got its attempt. A call for which the queue
// has no place is noted in scope, whose finish says what becomes of it.
//
// historyReferenced has the owners for which the signal_history baseline this
// fanout's fires would write has ANY reader (scale review #17a) - the caller
// computes it because the semantics are per-path: the signal path checks every
// subscriber on the metric (ownersWithPrevious); the event path passes
// nil, as an event trigger compares only with what it sent itself, and
// evalAndFire asks each webhook that.
func fanoutAndFire[E any](
	ctx context.Context,
	m *MetricListener,
	webhooks []*webhookcache.Webhook,
	vehicleDID string,
	raw json.RawMessage,
	eval *E,
	evaluate triggerEvalFn[E],
	build payloadBuilder[E],
	historyReferenced map[string]bool,
	scope *messageScope,
) error {
	if len(webhooks) == 0 {
		return nil
	}
	// Redelivery dedup (scale review #6): when this exact stream message
	// comes back (a backpressure NAK redelivers the WHOLE message), skip the
	// webhooks an earlier attempt was done with, fired or not. One that did
	// not fire must be skipped too: by now a later reading may have moved the
	// baseline a transition condition compares with, and this older one would
	// look like a change back. Without this, every redelivery re-enqueues the siblings that
	// succeeded — RecordFire (the cooldown write) only lands after delivery,
	// which lags precisely when the queue is backed up, so cooldown can't
	// gate the re-fire and the duplicates sustain the full-queue condition.
	// The mark set is per-pod; on another replica every webhook runs again.
	// One that fired sends the same webhook ID, which receivers drop, but a
	// transition condition can then fire for the older reading
	// (NATS_CONTRACT.md).
	meta, hasMeta := vtnats.MsgMetaFromContext(ctx)
	redelivered := hasMeta && meta.NumDelivered > 1
	// Marks are message-scoped: the NAK decision is the whole message's, so
	// a sample whose fanout fully enqueued must still be marked when ANOTHER
	// sample of the same message backpressures. The handler owns the scope
	// and flushes it once (messageScope.finish). Without a scope (a direct
	// call, as in tests) this fanout is the whole message and flushes itself.
	ownScope := scope == nil
	if ownScope {
		scope = newMessageScope()
	}
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(fanoutLimit)
	var (
		mu    sync.Mutex
		bpErr error
	)
	for _, wh := range webhooks {
		if redelivered && m.enqueued.Contains(enqueueKey{stream: meta.Stream, seq: meta.StreamSeq, sample: scope.sample, triggerID: wh.Trigger.ID}) {
			continue
		}
		group.Go(func() error {
			called, err := evalAndFire(groupCtx, m, wh, vehicleDID, raw, eval, evaluate, build, historyReferenced[wh.Trigger.OwnerDid])
			if errors.Is(err, webhookdispatcher.ErrQueueFull) {
				// Its owner's receiver doesn't keep up. What becomes of the call is
				// decided for the whole message, in messageScope.finish.
				scope.calls.noPlace(wh.Trigger.OwnerDid)
				return nil
			}
			if called {
				scope.calls.queued(wh.Trigger.OwnerDid)
			}
			if err == nil {
				if hasMeta {
					scope.marks.add(enqueueKey{stream: meta.Stream, seq: meta.StreamSeq, sample: scope.sample, triggerID: wh.Trigger.ID})
				}
				return nil
			}
			// Backpressure (the org host gave no answer) MUST propagate: it wraps
			// nats.ErrBackpressure so the PullLoop NAKs + redelivers instead of ACKing,
			// which would silently drop the fire (scale review #3). But it must NOT
			// propagate through the errgroup mid-fanout — that cancels groupCtx and
			// aborts un-attempted siblings, so one blip would leave the
			// whole remainder of the fanout for the next redelivery round. Collect it,
			// let every sibling take its shot, and return it after group.Wait so the
			// message still NAKs for the webhooks that didn't make it. Every OTHER
			// per-webhook failure (bad CEL, build error) stays swallowed — one bad webhook must never
			// NAK/redeliver the whole inbound message.
			if errors.Is(err, vtnats.ErrBackpressure) {
				mu.Lock()
				if bpErr == nil {
					bpErr = err
				}
				mu.Unlock()
				return nil
			}
			zerolog.Ctx(groupCtx).Error().Str("trigger_id", wh.Trigger.ID).Err(err).Msg("failed to process webhook")
			return nil
		})
	}
	_ = group.Wait() // goroutines only return nil; errors are collected above
	if ownScope {
		return scope.finish(m.enqueued, bpErr)
	}
	return bpErr
}

// messageScope carries one inbound stream message's enqueue marks and calls across
// its samples' fanouts, plus the index of the sample being fanned out. Both
// are shared by every sample of the message; sample differs per fanout.
type messageScope struct {
	marks  *enqueueMarks
	calls  *messageCalls
	sample int
}

func newMessageScope() *messageScope {
	return &messageScope{marks: &enqueueMarks{}, calls: &messageCalls{owners: map[string]bool{}}}
}

// messageCalls is whose calls one message made, and for whose there was no place.
type messageCalls struct {
	mu     sync.Mutex
	owners map[string]bool // with a call
	full   []string        // the owner of each call that found no place
}

func (c *messageCalls) queued(owner string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.owners[owner] = true
}

func (c *messageCalls) noPlace(owner string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.full = append(c.full, owner)
}

// othersWereCalled reports whether delivering the message again for a call that
// found no place could call somebody else twice.
func (c *messageCalls) othersWereCalled() bool {
	return slices.ContainsFunc(c.full, func(full string) bool {
		return len(c.owners) > 1 || (len(c.owners) == 1 && !c.owners[full])
	})
}

// forSample returns the scope for the sample at index i of the message,
// sharing the message's marks.
func (s *messageScope) forSample(i int) *messageScope {
	return &messageScope{marks: s.marks, calls: s.calls, sample: i}
}

// finish decides what becomes of the message, and returns err or, when it is to be
// delivered again for calls that found no place, that. Without another reason to
// deliver it again, such calls are dropped if another owner was called: only the
// replica that handled the message knows that it was, and the next may call it again.
//
// It then flushes the message's enqueue marks into the dedup ring ONLY when
// the message is about to NAK, i.e. err carries backpressure (adversarial
// review F3): marks exist solely so the redelivery skips already-enqueued
// webhooks, and only a NAK'd message ever redelivers. Marking every enqueue
// of every message filled the ring with entries no redelivery would ever
// read; at sustained load the FIFO eviction churned real marks out before
// the ~30s NAK redelivery landed. An ACK'd message leaves the ring untouched.
func (s *messageScope) finish(d *enqueueDedup, err error) error {
	if full := len(s.calls.full); full > 0 && !errors.Is(err, vtnats.ErrBackpressure) {
		if s.calls.othersWereCalled() {
			webhookdispatcher.CountOverShare(full)
		} else {
			err = errors.Join(err, webhookdispatcher.ErrQueueFull)
		}
	}
	if errors.Is(err, vtnats.ErrBackpressure) {
		s.marks.flushInto(d)
	}
	return err
}

// enqueueMarks collects the dedup keys of the webhooks one message is done
// with. Appended concurrently by the fanouts' errgroup
// goroutines; flushed into the listener's ring iff the message NAKs.
type enqueueMarks struct {
	mu   sync.Mutex
	keys []enqueueKey
}

func (c *enqueueMarks) add(k enqueueKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys = append(c.keys, k)
}

// flushInto writes the collected marks into the dedup ring. Nil-safe on d
// (tests build listeners without a ring).
func (c *enqueueMarks) flushInto(d *enqueueDedup) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, k := range c.keys {
		d.Add(k)
	}
}

// ownersWithPrevious returns the owners that have a webhook in the fanout with a
// transition condition (reads a previous* variable). Metric-scoped by
// construction: every webhook in a dispatch bucket shares the (vehicle,
// metric), so this is exactly "whose signal_history baseline for this
// metric has a reader." Threaded into each Job so the dispatcher skips the
// R=3 signal_history KV Put when nothing would ever read it (scale review
// #17a). Computed across ALL of an owner's webhooks, not per trigger: a
// non-transition trigger's fire still establishes the baseline a transition
// sibling compares against.
func ownersWithPrevious(webhooks []*webhookcache.Webhook) map[string]bool {
	owners := map[string]bool{}
	for _, wh := range webhooks {
		if wh.ReferencesPrevious {
			owners[wh.Trigger.OwnerDid] = true
		}
	}
	return owners
}

func evalAndFire[E any](
	ctx context.Context,
	m *MetricListener,
	wh *webhookcache.Webhook,
	vehicleDID string,
	raw json.RawMessage,
	eval *E,
	evaluate triggerEvalFn[E],
	build payloadBuilder[E],
	historyReferenced bool,
) (called bool, err error) {
	result, err := evaluate(ctx, wh.Delegation, wh.Trigger, wh.Program, wh.ReferencesPrevious, eval)
	if err != nil {
		return false, fmt.Errorf("failed to evaluate trigger: %w", err)
	}
	if !result.ShouldFire {
		// Also without a grant, nothing changes that the webhook's owner can see:
		// that a condition was met says something about the vehicle. That holds
		// for a webhook's tag as well: its subscription stays, and the vehicle
		// leaves the tag's members when the org host next says so.
		return false, nil
	}
	payload, err := build(wh.Trigger, eval)
	if err != nil {
		return false, fmt.Errorf("failed to create webhook payload: %w", err)
	}
	payload.Data.Tag = wh.Tag
	return m.handleTriggeredWebhook(ctx, wh.Trigger, raw, payload, historyReferenced || wh.ReferencesPrevious, result.StillAllowed)
}
