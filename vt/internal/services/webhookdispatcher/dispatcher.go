// Package webhookdispatcher decouples outbound webhook delivery from the
// JetStream message handler. The handler hands off a Job and returns; a
// worker pool owns the actual HTTP dispatch, state writes, audit publish,
// and the failure-count bookkeeping that drives the circuit breaker.
//
// The decoupling matters at scale. Sync delivery makes a slow receiver
// directly throttle our consumer because the JetStream message stays
// un-acked until the HTTP round-trip completes. With a worker pool, the
// consumer keeps pulling, MaxAckPending isn't consumed by a single slow
// destination, and per-pod connection pools stay warm independent of
// which replica evaluated which fire.
//
// The pool and the queue are shared by owner (fairQueue), so a slow receiver
// holds up the webhooks of its own owner only.
//
// Backpressure: when an owner has as many jobs waiting as it may, Enqueue
// returns ErrQueueFull. The
// caller (the JetStream handler) returns that error, the message is naked,
// and JetStream redelivers per its BackOff ladder. Consume_total{outcome=nak}
// climbs visibly, and once MaxDeliver is exhausted the message lands in the
// DLQ. Operators can tune workers / queue size from those signals.
//
// Pool size 0 = inline / synchronous mode. Used by single-replica deploys
// and tests that don't want the worker-pool machinery.
package webhookdispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/node-services/vt/internal/controllers/webhook"
	"github.com/DIMO-Network/node-services/vt/internal/db/models"
	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggersrepo"
	"github.com/DIMO-Network/node-services/vt/internal/services/triggerstate"
	"github.com/DIMO-Network/node-services/vt/internal/services/webhooksender"
	"github.com/DIMO-Network/server-garage/pkg/richerrors"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
)

// ErrQueueFull is returned by Enqueue when the webhook's owner has as many jobs
// waiting as it may. The
// caller (a JetStream handler) should propagate this so the message is naked
// and redelivered. We wrap nats.ErrUpstream so the PullLoop treats it
// as load-shed (long nak delay) rather than poison, and the messages that wait
// for one owner's slow receiver can't fill the consumer and stop delivery for
// the rest.
var ErrQueueFull = fmt.Errorf("webhook dispatcher queue full: %w", vtnats.ErrUpstream)

// ErrCooling is returned by Enqueue when the webhook has a cooldown and a call for the
// vehicle is under way: nothing was queued, as during the cooldown.
var ErrCooling = errors.New("a call for the vehicle is under way, and the webhook has a cooldown")

// Sender delivers a single webhook to its target URL. The body is the
// payload pre-marshaled by the dispatcher: one json.Marshal serves both the
// HTTP body and the audit record (scale review #17b - it used to be
// marshaled twice per fire).
type Sender interface {
	SendWebhookBody(ctx context.Context, t *models.Trigger, body []byte) error
}

// StateRecorder persists the fire to distributed state after successful
// delivery. RecordFire is called best-effort; errors are logged.
type StateRecorder interface {
	RecordFire(ctx context.Context, triggerID, metricName string, vehicleDID string, at time.Time, snapshot json.RawMessage) error
}

// AuditPublisher emits a record to the trigger-fired audit stream. The
// production implementation (auditqueue.Queue) is a bounded fire-and-forget
// queue; the raw nats client implementation is OK for synchronous mode and
// tests.
type AuditPublisher interface {
	PublishTriggerFired(ctx context.Context, owner string, record []byte) error
}

// FailureRepo lets the dispatcher drive the circuit breaker. Reset on
// success, increment on delivery failure; no other DB writes happen here.
type FailureRepo interface {
	// ResetTriggerFailureCounts is told of every webhook with a delivery that
	// succeeded, and has to look which of them have failures.
	ResetTriggerFailureCounts(ctx context.Context, triggers []*models.Trigger) error
	// began is when the delivery did.
	IncrementTriggerFailureCount(ctx context.Context, trigger *models.Trigger, began time.Time, failureReason error, maxFailureCount int) error
}

// Job is the unit of work flowing through the dispatcher.
type Job struct {
	Trigger    *models.Trigger
	Payload    *cloudevent.CloudEvent[webhook.WebhookPayload]
	Snapshot   json.RawMessage
	MetricName string
	VehicleDID string
	// HistoryReferenced is true when ANY of the owner's webhooks subscribed to this
	// (vehicle, metric) has a transition condition (references previous*) -
	// for an event, when this one has: each compares with its own last event -
	// i.e. the signal_history baseline this fire would write has at least
	// one reader. When false, onSuccess skips the R=3 signal_history KV Put
	// that nothing would ever read (scale review #17a). Metric-scoped, not
	// trigger-scoped: the firing trigger itself may not reference previous
	// while a sibling on the same metric does - the listener computes the
	// flag across the whole fanout.
	HistoryReferenced bool
	// Recheck returns the trigger as it is now, or nil when the call isn't to be
	// made any more. It is asked about a job that waited Config.RecheckAfter. Nil: the
	// job is sent as it is.
	Recheck func(ctx context.Context) (*models.Trigger, error)

	queued    time.Time
	admission admission // the host breaker's
}

// DefaultRecheckAfter is Config.RecheckAfter's default. A receiver that keeps up has none that wait so long. With one that
// doesn't, a job can wait for many minutes, in which the vehicle's data may have
// stopped being the owner's to have.
const DefaultRecheckAfter = 10 * time.Second

// FailureFlushInterval is how often the failure-count coalescer drains its
// in-memory accumulator into the DB. Default 1s: short enough that the
// circuit breaker reacts within the same second as the receiver outage,
// long enough that 32 workers hammering a broken receiver collapse into
// one UPDATE per trigger per second instead of one per delivery.
const DefaultFailureFlushInterval = time.Second

// Circuit-breaker defaults. The host breaker opens after a handful of
// consecutive failures to a receiver; the cooldown governs how long both the
// host breaker and the trigger-gate breaker stay open before a half-open
// trial.
const (
	defaultHostBreakerThreshold = 5
	defaultBreakerCooldown      = 30 * time.Second
)

// Config tunes pool size and queue depth.
type Config struct {
	// Workers is how many jobs of one owner run at once. A third more goroutines,
	// and one at least, are for the other owners (fairQueue). 0 means
	// synchronous mode: Enqueue does the work on the caller's goroutine.
	Workers int
	// QueueSize is how many jobs of one owner may wait, with a third more for the
	// other owners. Set comfortably above Workers - if
	// it's the same size, brief bursts immediately backpressure.
	QueueSize int
	// MaxFailureCount drives the circuit breaker; mirrors the listener's.
	MaxFailureCount int
	// JobTimeout is the per-attempt wall clock cap, protecting workers from
	// a wedged receiver. Default 30s matches the http client timeout.
	JobTimeout time.Duration
	// AuditTimeout caps the detached audit publish. Default 5s.
	AuditTimeout time.Duration
	// RetryAttempts is the number of in-worker retries on a webhook
	// delivery failure (in addition to the first attempt). Default 2 (so
	// up to 3 total attempts per job). Each retry uses exponential backoff
	// starting at RetryInitialDelay. The retry loop avoids the much heavier
	// JetStream redelivery path which re-runs CEL eval + perms + state KV.
	RetryAttempts int
	// RetryInitialDelay is the backoff before the first retry. Default
	// 100ms. Each subsequent retry multiplies by 5: 100ms, 500ms, 2.5s.
	RetryInitialDelay time.Duration
	// PerHostRPS is the per-pod per-receiver send rate ceiling. Multiple
	// triggers on the same destination share the budget naturally. 0
	// disables limiting (default). Set per receiver-tolerance, e.g. 50.
	PerHostRPS float64
	// PerHostBurst is the immediate token allowance per host. Defaults to
	// PerHostRPS so a short spike doesn't queue.
	PerHostBurst int

	// HostBreakerThreshold is the number of consecutive sends of one owner to one
	// target URL without an answer that trips its circuit breaker (finding #3e).
	// Once open, jobs for that URL are dropped instead of parking a worker on
	// JobTimeout, and don't count as failed deliveries. 0 uses
	// defaultHostBreakerThreshold; a negative value disables the host breaker.
	HostBreakerThreshold int
	// BreakerCooldown is how long a tripped host (and trigger) breaker stays
	// open before a half-open trial. 0 uses defaultBreakerCooldown.
	BreakerCooldown time.Duration

	// RecheckAfter is how long a job may wait before the reasons to send it are looked
	// at again (Job.Recheck). 0 = DefaultRecheckAfter.
	RecheckAfter time.Duration

	// FailureFlushInterval is the failure-count coalescer drain cadence.
	// 0 = DefaultFailureFlushInterval. Set to a negative value to disable
	// coalescing entirely (writes go straight to the repo, legacy
	// behaviour - only useful in tests that want immediate visibility).
	FailureFlushInterval time.Duration
}

// rateLimiter is the dispatch-side interface satisfied by hostLimiter
// (per-pod) and clusterLimiter (KV-shared). Both honour ctx cancellation
// and return nil when no limit applies.
type rateLimiter interface {
	Wait(ctx context.Context, target string) error
}

// Dispatcher owns the worker pool and the job channel.
type Dispatcher struct {
	cfg       Config
	sender    Sender
	state     StateRecorder
	audit     AuditPublisher
	repo      FailureRepo
	limiter   rateLimiter
	coalescer *failureCoalescer
	log       zerolog.Logger

	// hostBreaker keeps calls from a receiver (an owner's target URL) that gives
	// no answer (finding #3e). Owned by the dispatcher. triggerBreaker is the live
	// per-trigger failure gate (finding #3d) shared with the listener's
	// ShouldAttemptWebhook; nil disables it.
	hostBreaker    *Breaker
	triggerBreaker *Breaker

	queue *fairQueue
	wg    sync.WaitGroup

	// cooling holds the calls under way of webhooks with a cooldown. A cooldown
	// begins when a call is delivered, and until then nothing else says that
	// there is one.
	coolingMu sync.Mutex
	cooling   map[coolingKey]struct{}
}

type coolingKey struct{ triggerID, vehicleDID string }

// startCooling reports whether j may be queued: false when its webhook has a
// cooldown and a call for the vehicle under way.
func (d *Dispatcher) startCooling(j Job) bool {
	if j.Trigger.CooldownPeriod <= 0 {
		return true
	}
	d.coolingMu.Lock()
	defer d.coolingMu.Unlock()
	key := coolingKey{j.Trigger.ID, j.VehicleDID}
	if _, ok := d.cooling[key]; ok {
		return false
	}
	d.cooling[key] = struct{}{}
	return true
}

func (d *Dispatcher) stopCooling(j Job) {
	d.coolingMu.Lock()
	defer d.coolingMu.Unlock()
	delete(d.cooling, coolingKey{j.Trigger.ID, j.VehicleDID})
}

// WithClusterLimiter swaps the per-pod token bucket for a cluster-shared one
// backed by the supplied JetStream KV. Returns the dispatcher for chaining.
// Falls back to the per-pod limiter (or no limit) for the same call when
// the KV is nil or PerHostRPS <= 0.
//
// Apply BEFORE Run; the limiter is consulted inline in the worker's send
// path and isn't safe to swap once jobs are flowing.
func (d *Dispatcher) WithClusterLimiter(kv jetstream.KeyValue) *Dispatcher {
	cl := newClusterLimiter(kv, d.cfg.PerHostRPS, d.cfg.PerHostBurst, asHostLimiter(d.limiter))
	if cl != nil {
		d.limiter = cl
	}
	return d
}

// asHostLimiter is a tiny helper used by WithClusterLimiter to grab the
// existing per-pod limiter (if any) as the fallback. Returns nil when the
// current limiter is something else.
func asHostLimiter(l rateLimiter) *hostLimiter {
	if hl, ok := l.(*hostLimiter); ok {
		return hl
	}
	return nil
}

// GateKey is a webhook's key in the live failure gate, until its owner changes it: it
// starts anew then.
func GateKey(t *models.Trigger) string {
	return t.ID + " " + strconv.FormatInt(t.UpdatedAt.UnixMicro(), 10)
}

// WithTriggerBreaker wires the shared live per-trigger failure gate (finding
// #3d). The dispatcher records delivery outcomes into it and the listener's
// ShouldAttemptWebhook reads it, so a dead target stops being enqueued within
// the breaker cooldown rather than after the ~5-min cache refresh. Apply
// BEFORE Run; returns the dispatcher for chaining.
func (d *Dispatcher) WithTriggerBreaker(b *Breaker) *Dispatcher {
	d.triggerBreaker = b
	return d
}

// New builds a dispatcher. Call Run before Enqueue or jobs will block on a
// nil-ready queue.
func New(cfg Config, sender Sender, state StateRecorder, audit AuditPublisher, repo FailureRepo, log zerolog.Logger) *Dispatcher {
	if cfg.QueueSize < 1 {
		cfg.QueueSize = 1
	}
	if cfg.JobTimeout <= 0 {
		// A sane per-job wall-clock cap. The sender's own http client tops out
		// at ~30s (20s response-header), so 15s fails a wedged receiver
		// noticeably sooner while staying generous for any real webhook - and
		// the per-host breaker means a persistently dead target stops
		// consuming even that budget after it trips.
		cfg.JobTimeout = 15 * time.Second
	}
	if cfg.AuditTimeout <= 0 {
		cfg.AuditTimeout = 5 * time.Second
	}
	if cfg.RecheckAfter <= 0 {
		cfg.RecheckAfter = DefaultRecheckAfter
	}
	if cfg.MaxFailureCount < 1 {
		cfg.MaxFailureCount = 1
	}
	if cfg.RetryAttempts < 0 {
		cfg.RetryAttempts = 0
	}
	if cfg.RetryInitialDelay <= 0 {
		cfg.RetryInitialDelay = 100 * time.Millisecond
	}
	if cfg.PerHostBurst < 1 {
		cfg.PerHostBurst = int(cfg.PerHostRPS)
	}
	hl := newHostLimiter(cfg.PerHostRPS, cfg.PerHostBurst)
	var lim rateLimiter
	if hl != nil {
		lim = hl
	}
	cooldown := cfg.BreakerCooldown
	if cooldown <= 0 {
		cooldown = defaultBreakerCooldown
	}
	// A negative threshold disables the host breaker; 0 takes the default.
	var hostBreaker *Breaker
	switch {
	case cfg.HostBreakerThreshold < 0:
		hostBreaker = nil
	case cfg.HostBreakerThreshold == 0:
		hostBreaker = NewBreaker(defaultHostBreakerThreshold, cooldown, DefaultBreakerMaxKeys)
	default:
		hostBreaker = NewBreaker(cfg.HostBreakerThreshold, cooldown, DefaultBreakerMaxKeys)
	}
	d := &Dispatcher{
		cfg:         cfg,
		sender:      sender,
		state:       state,
		audit:       audit,
		repo:        repo,
		limiter:     lim,
		hostBreaker: hostBreaker,
		log:         log,

		cooling: map[coolingKey]struct{}{},
	}
	d.queue = newFairQueue(cfg.QueueSize, cfg.Workers, d.admit)
	flush := cfg.FailureFlushInterval
	if flush == 0 {
		flush = DefaultFailureFlushInterval
	}
	if flush > 0 && repo != nil {
		d.coalescer = newFailureCoalescer(repo, cfg.MaxFailureCount, flush, log)
	}
	return d
}

// Run starts the worker pool and blocks until ctx cancels. On cancel the
// workers drain every job still buffered in the queue before exiting, so a
// graceful shutdown (SIGTERM during a deploy) never loses an acked-but-unsent
// webhook. The caller MUST stop feeding Enqueue before cancelling ctx - the
// main shutdown sequence cancels the JetStream pull loops first and waits for
// them to exit - otherwise a late Enqueue can race a drained worker.
//
// Shutdown ordering inside Run:
//  1. workers drain the queue and exit
//  2. THEN the failure coalescer flushes, so failure counts recorded while
//     draining are folded into the final UPDATE instead of being dropped.
//
// Residual gap: a hard crash (SIGKILL / OOM / panic) still loses jobs sitting
// in the queue - at-least-once at the ingest boundary plus async dispatch
// can't survive that without persisting the queue. Graceful shutdown is
// lossless; an ungraceful exit is bounded by JetStream redelivery only for
// messages not yet acked.
func (d *Dispatcher) Run(ctx context.Context) error {
	if d.cfg.Workers <= 0 {
		return nil // synchronous mode: nothing to run
	}
	if d.coalescer != nil {
		// Detached context: the coalescer must outlive ctx cancel so failures
		// recorded during the worker drain still get flushed. We stop it
		// explicitly via Close() after the workers have finished.
		go d.coalescer.Run(context.Background())
	}
	for i := range workersFor(d.cfg.Workers) {
		d.wg.Add(1)
		go d.worker(ctx, i)
	}
	<-ctx.Done()
	d.queue.close()
	d.wg.Wait()
	if d.coalescer != nil {
		d.coalescer.Close()
	}
	return nil
}

// Enqueue submits a job. In synchronous mode the job runs inline. In async
// mode the job is queued; ErrQueueFull is returned when its owner has no slot
// left so the caller can nak the JetStream message.
func (d *Dispatcher) Enqueue(ctx context.Context, j Job) error {
	if d.cfg.Workers <= 0 {
		// Without a queue there is nowhere to wait for a trial.
		j.admission = d.admit(j)
		d.process(ctx, j)
		return nil
	}
	if !d.startCooling(j) {
		return ErrCooling
	}
	j.queued = time.Now()
	if !d.queue.put(j) {
		d.stopCooling(j)
		queueFull.Inc()
		return ErrQueueFull
	}
	queueDepth.Set(float64(d.queue.len()))
	return nil
}

func (d *Dispatcher) worker(ctx context.Context, id int) {
	defer d.wg.Done()
	log := d.log.With().Int("worker", id).Logger()
	log.Info().Msg("dispatcher worker started")
	// After ctx is cancelled the queue still hands out what is buffered, so
	// acked-but-unsent webhooks are delivered. Pull loops have stopped by then, so
	// no new jobs arrive. process() detaches the parent context, so deliveries
	// complete on their own JobTimeout.
	for {
		j, ok := d.queue.take()
		if !ok {
			log.Info().Msg("dispatcher worker stopping")
			return
		}
		queueDepth.Set(float64(d.queue.len()))
		d.process(ctx, j)
		d.stopCooling(j)
		d.queue.done(j)
	}
}

// receiverOf is whose endpoint a job goes to. It is the whole URL and not its host: on
// a host that many use, one webhook whose path hangs would otherwise keep back
// everybody else's calls. And it is the owner's: what another's calls met says nothing
// about this one's.
func receiverOf(t *models.Trigger) string { return t.OwnerDid + " " + t.TargetURI }

func (d *Dispatcher) admit(j Job) admission { return d.hostBreaker.Admit(receiverOf(j.Trigger)) }

// process runs the full delivery + bookkeeping for a single job. Used by
// both the worker pool and the inline mode.
//
// Includes in-worker retry with exponential backoff so a transient receiver
// hiccup doesn't bounce us back to JetStream redelivery (which would re-run
// CEL eval, permission checks, KV lookups - all wasted work for what's
// already a known-good fire). After RetryAttempts retries we surface the
// last error to the caller which propagates back to PullLoop.
func (d *Dispatcher) process(parent context.Context, j Job) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(detach(parent), d.cfg.JobTimeout)
	defer cancel()

	receiver := receiverOf(j.Trigger)
	if j.admission == trial {
		defer d.hostBreaker.EndTrial(receiver)
	}

	if j.Recheck != nil && !j.queued.IsZero() && start.Sub(j.queued) >= d.cfg.RecheckAfter {
		trigger, err := j.Recheck(ctx)
		if trigger == nil || err != nil {
			// Without an answer it isn't sent either. The org host answers each
			// (owner, vehicle) once a minute, so this is one that waited while the
			// org host was away.
			d.log.Info().Err(err).Str("triggerId", j.Trigger.ID).Msg("webhook call dropped after it waited: no longer to be sent")
			deliveryTotal.WithLabelValues("withdrawn").Inc()
			return
		}
		j.Trigger = trigger
	}
	if j.admission == refused && receiverOf(j.Trigger) == receiver {
		// Nobody asked the endpoint for this one, so it is no failed delivery: a
		// webhook would be switched off for an outage of seconds. One that stays
		// dead fails its trials, and is switched off for those.
		d.log.Info().Str("triggerId", j.Trigger.ID).Msg("webhook call dropped: its endpoint gave no answer just before")
		circuitOpen.Inc()
		deliveryTotal.WithLabelValues("not_tried").Inc()
		return
	}
	receiver = receiverOf(j.Trigger)

	// Marshal ONCE per job: the same bytes serve every retry attempt's HTTP
	// body and the audit record (scale review #17b - the payload used to be
	// marshaled in the sender per attempt and again for audit). A marshal
	// failure can't recover on retry, so treat it as an immediate delivery
	// failure with the usual bookkeeping.
	body, err := json.Marshal(j.Payload)
	if err != nil {
		d.onFailure(ctx, j, start, fmt.Errorf("failed to marshal webhook payload: %w", err))
		deliveryTotal.WithLabelValues("error").Inc()
		deliveryLatency.WithLabelValues("error").Observe(time.Since(start).Seconds())
		return
	}

	delay := d.cfg.RetryInitialDelay
	var lastErr error
retryLoop:
	for attempt := 0; attempt <= d.cfg.RetryAttempts; attempt++ {
		if attempt > 0 {
			retryTotal.Inc()
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				break retryLoop // with the error of the last send
			}
			delay *= 5
		}
		// Don't retry into an open circuit. The job was sent once at least, and
		// failed.
		if attempt > 0 && d.hostBreaker.Tripped(receiver) {
			circuitOpen.Inc()
			break retryLoop
		}
		// Per-host rate limit: blocks until the receiver's token bucket
		// allows another send. Critically, this happens INSIDE the worker
		// goroutine so other workers serving other receivers don't wait.
		if d.limiter != nil {
			if err := d.limiter.Wait(ctx, j.Trigger.TargetURI); err != nil {
				if lastErr == nil {
					lastErr = err
				}
				break
			}
		}
		err := d.sender.SendWebhookBody(ctx, j.Trigger, body)
		if err == nil {
			d.hostBreaker.RecordSuccess(receiver)
			d.onSuccess(ctx, j, body)
			deliveryTotal.WithLabelValues("ok").Inc()
			deliveryLatency.WithLabelValues("ok").Observe(time.Since(start).Seconds())
			return
		}
		lastErr = err
		// Only a TRANSPORT failure (unreachable, or no answer in time) counts
		// against the circuit breaker. Any HTTP-status failure (4xx/5xx) means the
		// receiver responded, so it closes the breaker as a success does, and
		// doesn't keep back a healthy sibling trigger with the same URL
		// (finding #4a). That includes 429 (adversarial review F1): a
		// rate-limiting receiver is alive and asking to slow down.
		if errors.Is(err, webhooksender.ErrUnreachable) {
			d.hostBreaker.RecordFailure(receiver)
		} else {
			d.hostBreaker.RecordSuccess(receiver)
		}
		// Permanent errors (4xx other than 408/425/429) won't recover on
		// retry. Skip remaining attempts so we don't burn per-host rate-
		// limit tokens on a broken receiver and don't tarpit other jobs
		// waiting for this worker.
		if errors.Is(err, webhooksender.ErrPermanent) {
			break retryLoop
		}
		// Rate-limited (429): retrying in-worker at 100ms/500ms is exactly
		// what the receiver asked us not to do, and it parks this worker
		// ~600ms+RTT per job. Stop now - the outcome is handled below as a
		// receiver-requested shed, not a delivery failure. (Scheduling a
		// retry at the receiver's Retry-After is out of scope; the hint is
		// logged in onRateLimited.)
		if errors.Is(err, webhooksender.ErrRateLimited) {
			break retryLoop
		}
	}
	// Third outcome (adversarial review F1): the receiver rate limited us.
	// Neither a success nor a failure - no FailureCount bookkeeping in
	// either direction, no breaker feed. The fire is dropped for good
	// (receiver-requested shed): the inbound message was acked once the job
	// was enqueued, so nothing redelivers it. The drop is counted under
	// vt_dispatcher_delivery_total{outcome="rate_limited"}.
	if errors.Is(lastErr, webhooksender.ErrRateLimited) {
		d.onRateLimited(j, lastErr)
		deliveryTotal.WithLabelValues("rate_limited").Inc()
		deliveryLatency.WithLabelValues("rate_limited").Observe(time.Since(start).Seconds())
		return
	}
	d.onFailure(ctx, j, start, lastErr)
	deliveryTotal.WithLabelValues("error").Inc()
	deliveryLatency.WithLabelValues("error").Observe(time.Since(start).Seconds())
}

// onRateLimited handles the 429 outcome (adversarial review F1). It must NOT
// increment the trigger's persistent FailureCount or advance the live trigger
// gate - at MAX_WEBHOOK_FAILURE_COUNT the trigger flips StatusFailed and is
// dropped from the cache permanently (re-enable requires a delivery success
// that can then never happen), which is the wrong fate for a trigger whose
// receiver is merely asking the fleet to slow down. It must not reset the
// failure count either: a shed says nothing about whether the target works.
func (d *Dispatcher) onRateLimited(j Job, err error) {
	rateLimitedTotal.Inc()
	evt := d.log.Warn().Err(err).
		Str("triggerId", j.Trigger.ID)
	var rl *webhooksender.RateLimitedError
	if errors.As(err, &rl) && rl.RetryAfter > 0 {
		evt = evt.Dur("retryAfter", rl.RetryAfter)
	}
	evt.Msg("webhook receiver rate limited (429); fire dropped, not counted as failure")
}

func (d *Dispatcher) onSuccess(ctx context.Context, j Job, body []byte) {
	// Close the live trigger gate: a good delivery clears the fast-path
	// failure state so the trigger is eligible to be enqueued again at once.
	d.triggerBreaker.RecordSuccess(GateKey(j.Trigger))
	// Every one is recorded: only the database knows of the failures that another
	// replica saw. Left there they would add up over many good deliveries, and
	// switch off a webhook whose endpoint works.
	if d.repo != nil {
		if d.coalescer != nil {
			d.coalescer.RecordSuccess(j.Trigger)
		} else if err := d.repo.ResetTriggerFailureCounts(ctx, []*models.Trigger{j.Trigger}); err != nil {
			d.log.Error().Err(err).Str("triggerId", j.Trigger.ID).Msg("failed to reset failure count")
		}
	}
	if d.state != nil {
		// The signal_history baseline is only worth its R=3 KV Put when some
		// webhook of the owner on the metric actually reads previous values; an empty
		// metricName is RecordFire's documented "skip the history write"
		// contract (scale review #17a). The trigger_state (cooldown) write
		// always happens, and holds nothing of the reading: it outlives
		// everything else that vt keeps of a vehicle.
		metric := triggerstate.SignalMetric(j.Trigger.OwnerDid, j.Trigger.MetricName)
		if j.Trigger.Service == triggersrepo.ServiceEvent {
			metric = triggerstate.EventMetric(j.Trigger.ID)
		}
		if !j.HistoryReferenced {
			metric = ""
		}
		if err := d.state.RecordFire(ctx, j.Trigger.ID, metric, j.VehicleDID, time.Now().UTC(), j.Snapshot); err != nil {
			d.log.Warn().Err(err).Str("triggerId", j.Trigger.ID).Msg("state recorder write failed")
		}
	}
	d.publishAudit(j, body)
}

func (d *Dispatcher) onFailure(ctx context.Context, j Job, began time.Time, err error) {
	d.log.Warn().Err(err).Str("triggerId", j.Trigger.ID).Msg("webhook delivery failed")
	richError, isWebhookFailure := richerrors.AsRichError(err)
	isWebhookFailure = isWebhookFailure && richError.Code == webhooksender.WebhookFailureCode
	if isWebhookFailure {
		// Advance the live trigger gate (finding #3d) so ShouldAttemptWebhook
		// stops enqueueing a dead target within the breaker cooldown, not the
		// ~5-min cache refresh. Done before the repo nil-check so the gate
		// works even in sync-mode / tests without a FailureRepo.
		d.triggerBreaker.RecordFailure(GateKey(j.Trigger))
	}
	if d.repo == nil {
		return
	}
	if isWebhookFailure {
		// Route through the coalescer when wired so a receiver outage
		// doesn't fan one UPDATE per worker per delivery at Postgres.
		// Without it (tests, sync mode), call the repo directly.
		if d.coalescer != nil {
			d.coalescer.Record(j.Trigger, began, err)
			return
		}
		if failErr := d.repo.IncrementTriggerFailureCount(ctx, j.Trigger, began, err, d.cfg.MaxFailureCount); failErr != nil {
			d.log.Error().Err(failErr).Str("triggerId", j.Trigger.ID).Msg("failed to handle webhook failure")
		}
	}
}

// publishAudit hands the audit record to the configured AuditPublisher. The
// record is the SAME marshaled bytes the HTTP delivery used (marshal once,
// scale review #17b) - what we audited is byte-for-byte what we sent. The
// production publisher is an auditqueue.Queue with a bounded buffer and a
// small drainer pool, so this returns immediately with no goroutine spawn.
// Tests and sync-mode setups can pass the raw NATS client; in that case the
// caller's goroutine takes the PublishAsync hit directly.
func (d *Dispatcher) publishAudit(j Job, record []byte) {
	if d.audit == nil {
		return
	}
	owner := j.Trigger.OwnerDid
	// Bounded by the AuditTimeout so even sync-mode setups don't deadlock if
	// the publisher wedges; queue-backed publishers reject on overflow
	// internally, observable via vt_audit_dropped_total.
	bgCtx, cancel := context.WithTimeout(context.Background(), d.cfg.AuditTimeout)
	defer cancel()
	if err := d.audit.PublishTriggerFired(bgCtx, owner, record); err != nil {
		d.log.Warn().Err(err).Str("triggerId", j.Trigger.ID).Msg("audit publish failed")
	}
}

// detach returns a context that inherits ctx's values but not its cancel.
// Used so a JetStream handler's cancellation doesn't abort the dispatcher's
// in-progress delivery + state writes.
func detach(parent context.Context) context.Context {
	return context.WithoutCancel(parent)
}

// QueueDepth returns the current queue depth. Useful for tests.
func (d *Dispatcher) QueueDepth() int {
	return d.queue.len()
}

func (d *Dispatcher) String() string {
	return fmt.Sprintf("Dispatcher(workers=%d queueDepth=%d/%d)", d.cfg.Workers, d.queue.len(), d.cfg.QueueSize)
}
