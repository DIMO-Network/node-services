package nats

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"golang.org/x/sync/semaphore"
)

// traceCtxKey carries a per-message trace identifier through the handler
// pipeline so downstream components (listener, dispatcher, sender) can stamp
// it on logs and outbound webhook headers. The format is "<stream>:<seq>";
// the JetStream message sequence is the natural span id - stable across
// redelivery on the same stream, distinct across streams, and lets ops
// grep one fire end-to-end.
type traceCtxKey struct{}

// WithTrace attaches the supplied trace id to ctx.
func WithTrace(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, traceCtxKey{}, id)
}

// TraceFromContext returns the trace id attached to ctx, or "" if none.
func TraceFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(traceCtxKey{}).(string); ok {
		return v
	}
	return ""
}

// MsgMeta carries the JetStream delivery metadata of the message a handler is
// currently processing. The listener uses (Stream, StreamSeq) as a stable
// per-message identity — unchanged across redelivery of the same message,
// distinct across streams — and NumDelivered to detect redelivery, so a
// backpressure NAK doesn't re-enqueue webhooks that already made it through
// on an earlier attempt (scale review #6).
type MsgMeta struct {
	Stream       string
	StreamSeq    uint64
	NumDelivered uint64
}

// msgMetaCtxKey keys the MsgMeta value on the handler context.
type msgMetaCtxKey struct{}

// WithMsgMeta attaches the delivery metadata to ctx.
func WithMsgMeta(ctx context.Context, m MsgMeta) context.Context {
	return context.WithValue(ctx, msgMetaCtxKey{}, m)
}

// MsgMetaFromContext returns the delivery metadata attached to ctx. ok is
// false when the handler wasn't invoked from a PullLoop (tests, replay
// tools) — callers must degrade gracefully to "first delivery" behavior.
func MsgMetaFromContext(ctx context.Context) (MsgMeta, bool) {
	m, ok := ctx.Value(msgMetaCtxKey{}).(MsgMeta)
	return m, ok
}

// PayloadHandler processes the raw JetStream message body. Returning nil acks
// the message; a non-nil error nak's it so JetStream redelivers per the
// consumer's BackOff ladder.
//
// Wrap with ErrBackpressure to signal that the failure is transient and
// purely a load-shed - the message itself isn't poison. The PullLoop will
// use BackpressureNakDelay instead of the consumer's BackOff, which buys
// time for the downstream queue to drain without burning MaxDeliver budget
// on a self-inflicted condition.
type PayloadHandler func(ctx context.Context, payload []byte) error

// ErrBackpressure marks a handler error as load-shed, not poison. Wrap with
// fmt.Errorf("%w: ...", ErrBackpressure) or errors.Join(ErrBackpressure, ...)
// so the PullLoop classifier picks it up.
var ErrBackpressure = errors.New("nats: handler backpressure")

// ErrUpstream is backpressure from a service the message's own vehicle was
// asked about, such as the org host not answering. It is redelivered as
// ErrBackpressure is, but waiting messages count against the consumer's
// MaxAckPending, and vehicles that keep failing must not fill it and stop
// delivery for the rest. So they may take half of MaxAckPending (pendingRoom);
// past that, a message goes to the DLQ at once.
var ErrUpstream = fmt.Errorf("upstream unavailable: %w", ErrBackpressure)

// ErrLimited is ErrUpstream from a service that answers, but only so many
// questions at a time, as after a cold start. The messages it does not get to
// come back spread over twice BackpressureNakDelay, or they would all be
// refused together again. Past the same half PullLoop holds a message and runs
// its handler again every holdRetry instead of dead-lettering it, but only for
// holdFor: a service that is still limiting after that is not catching up, and
// holding keeps every other message waiting too.
var ErrLimited = fmt.Errorf("limited: %w", ErrUpstream)

const (
	holdRetry = time.Second
	holdFor   = 2 * time.Minute
)

// holdWindow says whether messages may still be held: for holdFor from the
// first one, and again once none has asked for five times as long.
type holdWindow struct {
	mu          sync.Mutex
	since, last time.Time
}

func (h *holdWindow) open(now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if now.Sub(h.last) > 5*holdFor {
		h.since = now
	}
	h.last = now
	return now.Sub(h.since) < holdFor
}

// pendingRoom says whether one more message may wait without the waiting ones
// taking over half of the consumer's MaxAckPending. The count is the server's,
// for every process that shares the consumer, plus what this process has added
// since. It is asked for again once it is pendingAge old or this process has
// added an eighth of the room, so processes that fill it at the same moment
// cannot each take all of it.
type pendingRoom struct {
	max   int
	count func(context.Context) (int, error)

	mu      sync.Mutex
	pending int // the server's last count
	added   int // since then
	asked   time.Time
}

const pendingAge = time.Second

func (p *pendingRoom) take(ctx context.Context) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.added >= max(1, p.max/8) || time.Since(p.asked) >= pendingAge {
		// Without an answer the last count stands, with what was added to it.
		if n, err := p.count(ctx); err == nil {
			p.pending, p.added = n, 0
		}
		p.asked = time.Now()
	}
	if p.pending+p.added >= p.max {
		return false
	}
	p.added++
	return true
}

// errNoOutcome is why a message is dead-lettered that was delivered MaxDeliver
// times and still came back: the process handling it stopped, or its dead
// letter could not be written.
var errNoOutcome = errors.New("delivered the most times allowed, with no outcome")

// errTooManyWaiting is why a message is dead-lettered before its last attempt.
var errTooManyWaiting = errors.New("too many messages are waiting to be delivered again")

// BackpressureNakDelay is how long PullLoop holds a backpressure-flagged
// message before its first redelivery. Later ones take longer: the server takes
// AckWait off the delay and adds the BackOff rung the delivery is on, so with
// the default ladder it is 30s, then 75s, 165s and 345s, about ten minutes in
// all. Default 30s - long enough that we don't churn the queue, short enough
// that a brief spike clears soon.
var BackpressureNakDelay = 30 * time.Second

// PullLoop pulls in batches from the consumer and dispatches each message to
// handler in a bounded worker pool. Returns when ctx is cancelled or the
// consumer's Messages() iterator is closed.
//
// JetStream pull-consumer semantics:
//   - Ack on success.
//   - NakWithDelay on error using the next BackOff step from MaxDeliver state
//     (the server picks the step; we just ask for a redelivery).
//   - Up to maxInFlight handler goroutines run concurrently per pull loop.
func (c *Client) PullLoop(ctx context.Context, cons jetstream.Consumer, maxInFlight int, handler PayloadHandler) error {
	if maxInFlight < 1 {
		maxInFlight = 1
	}
	log := c.log.With().Str("component", "nats.pullloop").Logger()

	sem := semaphore.NewWeighted(int64(maxInFlight))
	waitForInFlight := func() {
		_ = sem.Acquire(context.Background(), int64(maxInFlight))
		sem.Release(int64(maxInFlight))
	}

	iter, err := cons.Messages(jetstream.PullMaxMessages(c.cfg.FetchBatch))
	if err != nil {
		return err
	}
	defer iter.Stop()

	// Cancel iterator when ctx cancels.
	go func() {
		<-ctx.Done()
		iter.Stop()
	}()

	info := cons.CachedInfo()
	room := &pendingRoom{max: max(1, info.Config.MaxAckPending/2), count: func(ctx context.Context) (int, error) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		// Asked for by name: Info on cons would write to what the iterator reads.
		now, err := c.JS.Consumer(ctx, info.Stream, info.Name)
		if err != nil {
			return 0, err
		}
		return now.CachedInfo().NumAckPending, nil
	}}
	held := &holdWindow{}
	for {
		msg, err := iter.Next()
		if err != nil {
			if errors.Is(err, jetstream.ErrMsgIteratorClosed) || ctx.Err() != nil {
				waitForInFlight()
				return ctx.Err()
			}
			log.Error().Err(err).Msg("pull iterator error")
			continue
		}

		if err := sem.Acquire(ctx, 1); err != nil {
			// Context cancelled. Nak so the message redelivers on the next leader.
			_ = msg.Nak()
			waitForInFlight()
			return ctx.Err()
		}

		go func(m jetstream.Msg) {
			defer sem.Release(1)
			meta, _ := m.Metadata()
			stream := ""
			var numDelivered uint64
			var arrived time.Time
			var seq uint64
			if meta != nil {
				stream = meta.Stream
				numDelivered = meta.NumDelivered
				arrived = meta.Timestamp
				seq = meta.Sequence.Stream
			}
			traceID := fmt.Sprintf("%s:%d", stream, seq)
			handlerCtx := WithTrace(ctx, traceID)
			// Delivery metadata rides the context so the listener's fanout
			// can dedup re-enqueues across redeliveries of this message.
			handlerCtx = WithMsgMeta(handlerCtx, MsgMeta{Stream: stream, StreamSeq: seq, NumDelivered: numDelivered})
			payload := m.Data()
			// Past MaxDeliver only the dead letter is still owed.
			var err error
			if maxDeliver := uint64(max(0, c.cfg.MaxDeliver)); maxDeliver > 0 && numDelivered > maxDeliver {
				err = errNoOutcome
			} else {
				err = handler(handlerCtx, payload)
			}
			last := c.cfg.MaxDeliver > 0 && numDelivered >= uint64(c.cfg.MaxDeliver)
			// mayWait: there is room for the message to wait to be delivered
			// again.
			mayWait := false
			for errors.Is(err, ErrUpstream) && !last {
				if ctx.Err() != nil {
					// The handler was cut short; the next process has a go.
					_ = m.Nak()
					return
				}
				if mayWait = room.take(ctx); mayWait || !errors.Is(err, ErrLimited) || !held.open(time.Now()) {
					break
				}
				// Held: keep the message from being delivered to another
				// process meanwhile. NumDelivered says it is not the first run,
				// so what this message already did is not done again.
				_ = m.InProgress()
				select {
				case <-ctx.Done():
					continue
				case <-time.After(holdRetry):
				}
				err = handler(WithMsgMeta(handlerCtx, MsgMeta{Stream: stream, StreamSeq: seq, NumDelivered: max(2, numDelivered)}), payload)
			}
			if err != nil {
				// Backpressure: handler refused work because a downstream
				// queue was full. Nak with a long delay so we don't burn
				// through MaxDeliver while the queue drains. We still count
				// these against MaxDeliver (JetStream doesn't let us not),
				// but the delays give about ten minutes before the DLQ, which
				// is plenty for a transient spike. The last attempt falls
				// through to the DLQ below.
				full := errors.Is(err, ErrUpstream) && !last && !mayWait
				if errors.Is(err, ErrBackpressure) && !last && !full {
					log.Warn().Err(err).Str("subject", m.Subject()).Uint64("attempt", numDelivered).Msg("backpressure; nak with delay")
					delay := BackpressureNakDelay
					if errors.Is(err, ErrLimited) {
						delay = rand.N(2 * delay)
					}
					_ = m.NakWithDelay(delay)
					MetricsConsume(stream, "nak_backpressure")
					MetricsEvalLatency(stream, "nak_backpressure", arrived)
					return
				}
				// Last attempt? Park it in the DLQ and terminally fail so the
				// stream doesn't keep redelivering forever. With too many
				// messages waiting it is parked there early.
				if last || full {
					if full {
						err = fmt.Errorf("%w: %w", errTooManyWaiting, err)
					}
					if dlqErr := c.publishDLQ(m, err); dlqErr != nil {
						// The consumer allows dlqAttempts deliveries past
						// MaxDeliver for this, so the message comes back.
						log.Error().Err(dlqErr).Str("subject", m.Subject()).Str("message", traceID).Uint64("attempt", numDelivered).Msg("dlq publish failed; trying again later")
						_ = m.NakWithDelay(BackpressureNakDelay)
						MetricsConsume(stream, "nak")
						MetricsEvalLatency(stream, "nak", arrived)
						return
					}
					_ = m.Term()
					MetricsConsume(stream, "dlq")
					MetricsEvalLatency(stream, "dlq", arrived)
					return
				}
				log.Error().Err(err).Str("subject", m.Subject()).Uint64("attempt", numDelivered).Msg("handler failed; nak")
				_ = m.NakWithDelay(0)
				MetricsConsume(stream, "nak")
				MetricsEvalLatency(stream, "nak", arrived)
				return
			}
			if err := m.Ack(); err != nil {
				log.Warn().Err(err).Str("subject", m.Subject()).Msg("ack failed")
			}
			MetricsConsume(stream, "ack")
			MetricsEvalLatency(stream, "ack", arrived)
		}(msg)
	}
}

// MustWaitFor blocks up to d for the JetStream account info round-trip. Used
// for startup sanity checks where the caller wants a single short timeout
// instead of layering its own context.
func (c *Client) MustWaitFor(ctx context.Context, d time.Duration) error {
	if c == nil || c.JS == nil {
		return errors.New("nats client not initialized")
	}
	cctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	_, err := c.JS.AccountInfo(cctx)
	return err
}
