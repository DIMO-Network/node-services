package orgfeed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/rs/zerolog"
)

// Stream settings.
const (
	// StreamMaxAge is how long the stream keeps a commit. Older history comes
	// from the org's host (HostSource); the host's store, not the stream, is
	// the source of truth.
	StreamMaxAge = 7 * 24 * time.Hour
	// StreamDuplicates is the window in which a republished commit (same
	// MsgID) is stored once.
	StreamDuplicates = 10 * time.Minute
)

// StreamConfig is Stream as the hub runs it: every coverage subject, from
// every host, kept for StreamMaxAge.
func StreamConfig() jetstream.StreamConfig {
	return jetstream.StreamConfig{
		Name:        Stream,
		Description: "Org commits, as each org signed them (did-directory spec 2026-12-02 §5)",
		Subjects:    []string{subjectRoot + ".>"},
		Storage:     jetstream.FileStorage,
		Retention:   jetstream.LimitsPolicy,
		MaxAge:      StreamMaxAge,
		Duplicates:  StreamDuplicates,
		Discard:     jetstream.DiscardOld,
	}
}

// EnsureStream creates Stream, or updates it to StreamConfig. Only the hub's
// operator, or a single-install host, runs it: a self-hosted host's account
// may publish and nothing more.
func EnsureStream(ctx context.Context, js jetstream.JetStream) (jetstream.Stream, error) {
	return js.CreateOrUpdateStream(ctx, StreamConfig())
}

// EnsureStreamRetrying runs EnsureStream until it succeeds, every interval,
// telling onErr of each failure: a host that creates the stream and starts
// before its NATS waits for it instead of exiting. It returns nil once the
// stream exists, or ctx's error.
func EnsureStreamRetrying(ctx context.Context, js jetstream.JetStream, every time.Duration, onErr func(error)) error {
	for {
		attempt, cancel := context.WithTimeout(ctx, max(every, 5*time.Second))
		_, err := EnsureStream(attempt, js)
		cancel()
		if err == nil {
			return nil
		}
		onErr(err)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
	}
}

// JetStreamSink publishes commits to Stream and waits for the stream's ack.
// It works over any connection that reaches the stream: the cloud's NATS, a
// node's NATS that is a leaf of the hub, or a self-hosted host's own outbound
// connection to the hub.
type JetStreamSink struct {
	JS jetstream.JetStream
}

// Publish publishes one message with its message ID, and expects Stream to
// store it, so an ack from any other stream sharing the subject is an error.
func (s *JetStreamSink) Publish(ctx context.Context, subject, msgID string, data []byte) error {
	_, err := s.JS.Publish(ctx, subject, data, jetstream.WithMsgID(msgID), jetstream.WithExpectStream(Stream))
	return err
}

// ConsumeOptions configures Consume.
type ConsumeOptions struct {
	// Durable names a durable consumer, which the server keeps the position of
	// across restarts; it starts at the beginning of the stream the first
	// time. Empty makes an ephemeral consumer that starts at new messages, and
	// Consume first catches up every org in Orgs from its host.
	Durable string
	// Orgs limits the consumer to these orgs' subjects; empty follows every
	// org on the stream.
	Orgs []string
	// RetryDelay is the first wait before a commit that could not apply yet
	// comes again: a gap its host could not fill, keys a moment behind a
	// rotation, an Apply that failed. It doubles with each delivery, up to
	// MaxRetryDelay. Five seconds when zero.
	RetryDelay time.Duration
	// MaxDeliveries bounds how often one message is tried before it is
	// terminated: 20 when zero, about three hours at the default delays. A
	// commit given up on is not lost to the follower: its org's next commit
	// fills it from the host, as CatchUp does.
	MaxDeliveries int
	Log           zerolog.Logger
}

// Consumer settings.
const (
	// MaxRetryDelay caps the wait between deliveries of one message.
	MaxRetryDelay = 15 * time.Minute
	// consumerAckWait is how long the server waits for an answer to a
	// delivery before it delivers again. A worker taking a commit tells the
	// server it is still at it every inProgressEvery, through a slow fill.
	consumerAckWait = 2 * time.Minute
	inProgressEvery = 30 * time.Second
	// orgQueue is how many messages of one org wait for its worker, and
	// workerIdle how long a worker with none waits before it exits.
	orgQueue   = 64
	workerIdle = time.Minute
)

func (o ConsumeOptions) delay(delivered int) time.Duration {
	d := o.RetryDelay
	if d <= 0 {
		d = 5 * time.Second
	}
	for i := 1; i < delivered && d < MaxRetryDelay; i++ {
		d *= 2
	}
	return min(d, MaxRetryDelay)
}

func (o ConsumeOptions) maxDeliveries() int {
	if o.MaxDeliveries <= 0 {
		return 20
	}
	return o.MaxDeliveries
}

// Consume feeds Stream to f until ctx is done. Each org's messages go to a
// worker of their own, in the order they arrive, so an org whose host is slow
// or gone holds up its own commits only. Each message is acked once f applied
// it or found it already applied. One that will never apply (malformed, a
// redaction of a commit its host does not have, an org f halted) is
// terminated. Anything else comes again after a delay that grows with each
// delivery, until MaxDeliveries.
func Consume(ctx context.Context, js jetstream.JetStream, f *Follower, opts ConsumeOptions) error {
	cfg := jetstream.ConsumerConfig{
		Durable:       opts.Durable,
		AckPolicy:     jetstream.AckExplicitPolicy,
		AckWait:       consumerAckWait,
		DeliverPolicy: jetstream.DeliverAllPolicy,
	}
	if opts.Durable == "" {
		cfg.DeliverPolicy = jetstream.DeliverNewPolicy
		// Long enough to outlast a reconnect; the server removes it after.
		cfg.InactiveThreshold = time.Hour
	}
	for _, org := range opts.Orgs {
		filter, err := OrgSubjects(org)
		if err != nil {
			return err
		}
		cfg.FilterSubjects = append(cfg.FilterSubjects, filter)
	}
	cons, err := js.CreateOrUpdateConsumer(ctx, Stream, cfg)
	if err != nil {
		return fmt.Errorf("consumer on %s: %w", Stream, err)
	}
	if opts.Durable == "" {
		for _, org := range opts.Orgs {
			if err := f.CatchUp(ctx, org); err != nil {
				opts.Log.Warn().Err(err).Str("org", org).Msg("Catch-up from the org's host failed; the next commit retries it")
			}
		}
	}
	d := &dispatcher{ctx: ctx, f: f, opts: opts, queues: map[string]chan jetstream.Msg{}}
	cc, err := cons.Consume(d.dispatch, jetstream.ConsumeErrHandler(func(_ jetstream.ConsumeContext, err error) {
		opts.Log.Warn().Err(err).Str("stream", Stream).Msg("Commit feed consumer error")
	}))
	if err != nil {
		return err
	}
	<-ctx.Done()
	cc.Stop()
	d.wg.Wait()
	return ctx.Err()
}

// dispatcher hands each message to its org's worker, starting one when the
// org has none. A worker with nothing to do for workerIdle exits, so orgs
// named by junk leave nothing behind.
type dispatcher struct {
	ctx    context.Context
	f      *Follower
	opts   ConsumeOptions
	mu     sync.Mutex
	queues map[string]chan jetstream.Msg
	wg     sync.WaitGroup
}

func (d *dispatcher) dispatch(msg jetstream.Msg) {
	org, err := SubjectOrg(msg.Subject())
	if err != nil {
		d.opts.Log.Warn().Err(err).Str("subject", msg.Subject()).Msg("Commit refused")
		_ = msg.Term()
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	q, ok := d.queues[org]
	if !ok {
		q = make(chan jetstream.Msg, orgQueue)
		d.queues[org] = q
		d.wg.Add(1)
		go d.work(org, q)
	}
	select {
	case q <- msg:
	case <-d.ctx.Done():
	}
}

func (d *dispatcher) work(org string, q chan jetstream.Msg) {
	defer d.wg.Done()
	idle := time.NewTimer(workerIdle)
	defer idle.Stop()
	for {
		select {
		case msg := <-q:
			d.handle(msg)
			idle.Reset(workerIdle)
		case <-idle.C:
			d.mu.Lock()
			if len(q) == 0 {
				delete(d.queues, org)
				d.mu.Unlock()
				return
			}
			d.mu.Unlock()
			idle.Reset(workerIdle)
		case <-d.ctx.Done():
			return
		}
	}
}

func (d *dispatcher) handle(msg jetstream.Msg) {
	done := make(chan struct{})
	defer close(done)
	go func() {
		t := time.NewTicker(inProgressEvery)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				_ = msg.InProgress()
			}
		}
	}()

	e, err := decode(msg.Subject(), msg.Data())
	if err == nil {
		err = d.f.Receive(d.ctx, e)
	}
	delivered := 1
	if md, mdErr := msg.Metadata(); mdErr == nil {
		delivered = int(md.NumDelivered)
	}
	log := d.opts.Log
	switch {
	case err == nil:
		_ = msg.Ack()
	case errors.Is(err, ErrInvalid), errors.Is(err, ErrHalted), errors.Is(err, ErrForked):
		log.Warn().Err(err).Str("subject", msg.Subject()).Msg("Commit refused")
		_ = msg.Term()
	case delivered >= d.opts.maxDeliveries():
		log.Warn().Err(err).Str("subject", msg.Subject()).Int("deliveries", delivered).Msg("Commit given up on; the org's next commit fills it from the host")
		_ = msg.Term()
	default:
		log.Debug().Err(err).Str("subject", msg.Subject()).Int("deliveries", delivered).Msg("Commit not applied yet; retrying")
		_ = msg.NakWithDelay(d.opts.delay(delivered))
	}
}

// decode reads a message as an entry of the org its subject names.
func decode(subject string, data []byte) (*Entry, error) {
	org, err := SubjectOrg(subject)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	var e Entry
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if e.DID != org {
		return nil, fmt.Errorf("%w: a commit of %s under %s's subject", ErrInvalid, e.DID, org)
	}
	return &e, nil
}

// Connect dials NATS for a feed publisher or consumer: url with an optional
// credentials file (a self-hosted host's or a node's account on the hub), and
// a JetStream domain when the stream lives in another one (the hub's, seen
// from a leaf node). It reconnects for as long as the process runs.
func Connect(url, creds, domain, name string) (*nats.Conn, jetstream.JetStream, error) {
	opts := []nats.Option{nats.Name(name), nats.MaxReconnects(-1), nats.RetryOnFailedConnect(true)}
	if creds != "" {
		opts = append(opts, nats.UserCredentials(creds))
	}
	nc, err := nats.Connect(url, opts...)
	if err != nil {
		return nil, nil, err
	}
	var js jetstream.JetStream
	if domain != "" {
		js, err = jetstream.NewWithDomain(nc, domain)
	} else {
		js, err = jetstream.New(nc)
	}
	if err != nil {
		nc.Close()
		return nil, nil, err
	}
	return nc, js, nil
}
