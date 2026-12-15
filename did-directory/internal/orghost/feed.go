package orghost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/internal/orghost/store"
	"github.com/DIMO-Network/node-services/did-directory/pkg/orgfeed"
	"github.com/rs/zerolog"
)

// Publisher defaults.
const (
	DefaultFeedSweep = 30 * time.Second
	defaultFeedBatch = 100
)

// FeedSink publishes one message to the commit feed and returns once the
// stream has stored it: orgfeed.JetStreamSink.
type FeedSink interface {
	Publish(ctx context.Context, subject, msgID string, data []byte) error
}

// Publisher puts every commit this host appends on the commit feed (spec
// 2026-12-02 §5), under coverage.<HostID>.<org>.<collection>, exactly as the
// org signed it, except control openings, which leave redacted to their place
// in the log (orgfeed.FeedEntry, decision 21).
//
// The store is the outbox. Each org's published seq says how far its log is
// on the stream; a publish reads the commits past it, sends them in order and
// moves it. A commit's append cues its org at once (Notify), and a sweep over
// every org on a timer picks up whatever a cue missed: a publish that failed
// while the hub was unreachable, a crash between append and publish, another
// replica's appends. A commit sent twice carries the same message ID, so the
// stream stores it once inside its duplicate window, and followers ignore one
// they already applied. Nothing is lost while NATS is down, which is what a
// self-hosted host on a link to DIMO's hub needs.
type Publisher struct {
	Store store.Store
	Sink  FeedSink
	// HostID names this host in subjects; its NATS account may publish only
	// under coverage.<HostID>.>.
	HostID string
	// Sweep is how often every org is checked; DefaultFeedSweep when zero.
	Sweep time.Duration
	// Batch is how many commits are read from the store at a time.
	Batch int
	Log   zerolog.Logger

	once sync.Once
	wake chan string
}

// Notify cues org for publishing. It never blocks: when the queue is full the
// sweep catches the org instead.
func (p *Publisher) Notify(org string) {
	p.setup()
	select {
	case p.wake <- org:
	default:
	}
}

// Run publishes on every cue and every sweep until ctx is done. Publishes run
// one at a time, so one org's commits go out in order.
func (p *Publisher) Run(ctx context.Context) {
	p.setup()
	sweep := p.Sweep
	if sweep <= 0 {
		sweep = DefaultFeedSweep
	}
	tick := time.NewTicker(sweep)
	defer tick.Stop()
	if err := p.SweepAll(ctx); err != nil && ctx.Err() == nil {
		p.Log.Warn().Err(err).Msg("Commit feed sweep left orgs unpublished; retrying on the next")
	}
	for {
		select {
		case <-ctx.Done():
			return
		case org := <-p.wake:
			if err := p.PublishOrg(ctx, org); err != nil && ctx.Err() == nil {
				p.Log.Warn().Err(err).Str("org", org).Msg("Commit feed publish failed; the sweep retries")
			}
		case <-tick.C:
			if err := p.SweepAll(ctx); err != nil && ctx.Err() == nil {
				p.Log.Warn().Err(err).Msg("Commit feed sweep left orgs unpublished; retrying on the next")
			}
		}
	}
}

// SweepAll publishes what is left of every org's log. One org's failure does
// not stop the others; the errors are joined.
func (p *Publisher) SweepAll(ctx context.Context) error {
	orgs, err := p.Store.OrgDIDs(ctx)
	if err != nil {
		return fmt.Errorf("list orgs: %w", err)
	}
	var errs []error
	for _, org := range orgs {
		if err := p.PublishOrg(ctx, org); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", org, err))
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return errors.Join(errs...)
}

// PublishOrg sends org's commits past its published seq, in order, and moves
// the published seq as the stream stores them.
func (p *Publisher) PublishOrg(ctx context.Context, org string) error {
	batch := p.Batch
	if batch <= 0 {
		batch = defaultFeedBatch
	}
	after, err := p.Store.PublishedSeq(ctx, org)
	if err != nil {
		return err
	}
	for {
		commits, err := p.Store.Commits(ctx, org, after, batch)
		if err != nil {
			return err
		}
		if len(commits) == 0 {
			return nil
		}
		for i := range commits {
			c := &commits[i]
			subject, err := orgfeed.Subject(p.HostID, c)
			if err != nil {
				return err
			}
			data, err := json.Marshal(orgfeed.FeedEntry(*c))
			if err != nil {
				return err
			}
			if err := p.Sink.Publish(ctx, subject, orgfeed.MsgID(c), data); err != nil {
				if i > 0 {
					_ = p.Store.SetPublishedSeq(ctx, org, commits[i-1].Seq)
				}
				return fmt.Errorf("publish seq %d: %w", c.Seq, err)
			}
		}
		after = commits[len(commits)-1].Seq
		if err := p.Store.SetPublishedSeq(ctx, org, after); err != nil {
			return err
		}
		if len(commits) < batch {
			return nil
		}
	}
}

func (p *Publisher) setup() {
	p.once.Do(func() { p.wake = make(chan string, 1024) })
}
