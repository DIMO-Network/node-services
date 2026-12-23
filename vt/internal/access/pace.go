package access

import (
	"fmt"
	"time"

	vtnats "github.com/DIMO-Network/node-services/vt/internal/nats"
)

// pace is the line questions stand in while the org host limits vt. A node's
// rate there is far below what a cold start asks for: every active vehicle at
// once. So from the first 429 on, questions are asked in the order they came,
// a batch each paceTick, as large as the host has shown it takes, until nobody
// is left in line. Nothing in here fails a question; the checks that asked it
// come back for the answer.
type pace struct {
	on    bool
	queue []*ask
	// since is when this spell of limiting began: 429s less than hungFor apart
	// are one spell. busyAt is the last of them, and okAt the last answer.
	since, busyAt, okAt time.Time
	// Of the batch before the next tick: how many were answered and limited, and
	// the longest Retry-After.
	ok, busy int
	after    time.Duration
}

const (
	paceTick = time.Second
	// The batch starts here, is what the host took when it limits some of one,
	// and grows by a fifth when it takes a whole one.
	firstBatch = 10
	maxBatch   = 200
	// catchUp is how long vt counts on getting through the line. A node that is
	// limited for longer has more vehicles than its rate allows, not a cold
	// start.
	catchUp = 5 * time.Minute
)

// limitedLocked puts a, which the host answered with a 429, at the head of the
// line.
func (c *Checker) limitedLocked(a *ask, after time.Duration) {
	p, now := &c.pace, time.Now()
	if now.Sub(p.busyAt) > hungFor {
		p.since = now
	}
	p.busyAt = now
	p.busy++
	p.after = max(p.after, after)
	p.queue = append([]*ask{a}, p.queue...)
	if !p.on {
		p.on = true
		go c.runPace()
	}
}

func (c *Checker) runPace() {
	batch := firstBatch
	for first := true; ; first = false {
		c.mu.Lock()
		wait := max(paceTick, c.pace.after)
		c.pace.after = 0
		c.mu.Unlock()
		time.Sleep(wait)

		c.mu.Lock()
		p := &c.pace
		switch {
		case first:
		case p.busy > 0:
			batch = max(1, p.ok)
		case p.ok >= batch:
			batch = min(maxBatch, batch+max(1, batch/5))
		}
		limited := p.busy > 0
		p.ok, p.busy = 0, 0
		if len(p.queue) == 0 && !limited {
			p.on = false
			c.mu.Unlock()
			return
		}
		n := min(batch, len(p.queue))
		for _, a := range p.queue[:n] {
			c.sendLocked(a)
		}
		p.queue = append([]*ask(nil), p.queue[n:]...)
		c.mu.Unlock()
	}
}

// unanswered marks err as a failure to get an answer yet: ErrLimited while the
// host is only making vt wait its turn, and is getting through the line, and
// ErrUpstream otherwise.
func (c *Checker) unanswered(err error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := &c.pace
	if p.on && time.Since(p.since) < catchUp && (time.Since(p.okAt) < hungFor || time.Since(p.since) < hungFor) {
		return fmt.Errorf("%w: %w: %w", ErrUnavailable, vtnats.ErrLimited, err)
	}
	return transient(err)
}

// BusyError is the org host limiting vt (429).
type BusyError struct{ RetryAfter time.Duration }

func (e *BusyError) Error() string {
	return fmt.Sprintf("%v: org host: too many requests, retry after %s", ErrUnavailable, e.RetryAfter)
}

func (e *BusyError) Unwrap() []error { return []error{ErrUnavailable, vtnats.ErrUpstream} }
