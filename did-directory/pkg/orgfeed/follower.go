// Package orgfeed follows org repositories as their hosts publish them on NATS
// JetStream (spec 2026-12-02 §5, design spec §11.2).
//
// An org host publishes every commit it appends on Stream under
// coverage.<host>.<org>.<collection>: exactly as the org signed it, or, for a
// control opening, redacted to its place in the log (Entry, design decision
// 21). A Follower takes those entries and hands each signed commit to its
// Apply in seq order, after checking it the way the registry's mirror checks
// operations: NATS carries commits, it does not vouch for them.
//
//   - Every commit verifies against the org's #dimo_org keys as the directory
//     publishes them (Keys), at its committedAt, so a host can publish only
//     what an org key signed, whoever runs it.
//   - Entries apply in seq order, each naming the one before as prev. A gap is
//     filled from the org's host over HTTP (Source) before anything past it
//     applies; what the host serves is checked the same way.
//   - A redaction is unsigned, and nothing in it shows what the commit was,
//     so the follower never moves past one on its own: it takes the commit at
//     that seq whole from the org's host (which must list the follower in
//     FEED_READER_DIDS), verifies it, and hands a private opening to Apply
//     withheld. An opening its controller marked public travels whole. A host
//     that will not serve a commit whole stops the follower at that seq, so
//     no one, the org's own host included, can hide a commit as an opening.
//   - Two different commits signed by the org's key at one seq, or a signed
//     commit whose prev is not the signed commit before it, mean the key's
//     holder equivocated, and the follower halts that org rather than choose.
//     Nothing a publisher without the key sends can halt an org.
//
// Followers keep the last commit they applied per org (Heads), not history,
// so an entry older than that is ignored unverified. Apply sees each commit
// in order; it may see one again if recording the head fails after it, so it
// should be idempotent.
package orgfeed

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/DIMO-Network/node-services/did-directory/pkg/repo"
)

var (
	// ErrInvalid is an entry that is malformed, or a redaction of a seq the
	// org's host does not have. It will never apply, and changes nothing.
	ErrInvalid = errors.New("invalid feed entry")
	// ErrUnverified is a commit that does not verify against the org's keys
	// as the follower knows them. It changes nothing, and is retryable a
	// bounded number of times: the org may have rotated a moment ago, and a
	// refresh of its keys is honoured at most once per DirectoryKeys'
	// MinRefresh.
	ErrUnverified = errors.New("commit does not verify")
	// ErrForked is two different validly signed commits at one seq of an org's
	// log. The follower halts the org.
	ErrForked = errors.New("org log forked")
	// ErrHalted is returned for every commit of an org the follower halted.
	ErrHalted = errors.New("org is halted")
	// ErrGap is a commit past a gap the source could not fill, or with no
	// source to ask. Nothing past the head applies; it is retryable.
	ErrGap = errors.New("commits are missing before this one")

	// errNotServed is a fill that reached the end of the log the org's host
	// serves before the seq it was asked for.
	errNotServed = errors.New("past the end of the log its host serves")
)

// Head is the last commit applied for an org: its seq and CID. The zero Head
// is an org nothing has been applied for.
type Head struct {
	Seq int64  `json:"seq"`
	CID string `json:"cid"`
	// Halted says why the follower halted the org, kept with the head so a
	// restart does not forget it.
	Halted string `json:"halted,omitempty"`
}

// Keys answers an org's #dimo_org keys over time. refresh asks for the
// directory's current answer rather than a cached one: the follower asks so
// once when a commit does not verify, since the org may have rotated since.
type Keys interface {
	Keys(ctx context.Context, org string, refresh bool) (repo.KeySchedule, error)
}

// Source serves an org's log after a seq, in order, a page at a time, as a
// feed reader sees it (openings redacted): the org host's GET
// /orgs/:org/commits. An empty page means there is nothing after.
type Source interface {
	Commits(ctx context.Context, org string, after int64) ([]Entry, error)
}

// Heads keeps each org's head across restarts. Head answers the zero Head for
// an org it holds nothing for.
type Heads interface {
	Head(ctx context.Context, org string) (Head, error)
	SetHead(ctx context.Context, org string, h Head) error
}

// Follower applies org commits once each, in order, after verifying them. It
// is safe for concurrent use; commits of one org are taken one at a time.
type Follower struct {
	// Keys is required.
	Keys Keys
	// Source fills gaps. Without one, a commit past a gap is ErrGap.
	Source Source
	// Heads keeps the heads; nil keeps them in memory.
	Heads Heads
	// Apply is called with each commit once it has verified, in seq order. An
	// error leaves the head where it was, so the commit comes again. A private
	// control opening reaches it as a tombstone of its record key, with no
	// record and no signature (Withheld).
	Apply func(ctx context.Context, c *repo.Committed) error

	init   sync.Once
	mem    *MemoryHeads
	mu     sync.Mutex
	locks  map[string]*orgLock
	halted map[string]error
}

type orgLock struct {
	mu    sync.Mutex
	users int
}

// Halted returns why org is halted in this process, or nil. Receive and
// CatchUp also refuse an org halted before a restart (Head.Halted).
func (f *Follower) Halted(org string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.halted[org]
}

// Receive takes one entry as it arrived on the stream. It returns nil once
// the commit at its seq is applied, or found to be one already taken.
// ErrInvalid and ErrHalted mean the entry will never apply; anything else is
// retryable.
//
// A redaction is unsigned and says nothing the follower can check about what
// the commit was, so it is only a hint that its seq exists: the follower takes
// that commit whole from the org's host and verifies it. It never moves past
// a seq on anything less than the signed commit at it.
func (f *Follower) Receive(ctx context.Context, e *Entry) error {
	org := e.DID
	if e.Seq < 1 {
		return fmt.Errorf("%w: %s seq %d", ErrInvalid, org, e.Seq)
	}
	if e.Redacted {
		if err := checkRedaction(e); err != nil {
			return err
		}
	}
	unlock := f.lock(org)
	defer unlock()
	head, err := f.head(ctx, org)
	if err != nil {
		return err
	}
	if e.Redacted {
		if e.Seq <= head.Seq {
			return nil
		}
		_, err := f.fill(ctx, org, head, e.Seq)
		if errors.Is(err, errNotServed) {
			return fmt.Errorf("%w: %s seq %d is a redaction of a commit its host does not have", ErrInvalid, org, e.Seq)
		}
		return err
	}
	if e.Seq < head.Seq {
		return nil
	}
	cid, err := f.verify(ctx, &e.Committed)
	if err != nil {
		return err
	}
	if e.Seq == head.Seq {
		if cid != head.CID {
			return f.halt(ctx, org, head, fmt.Errorf("%w: seq %d is %s here and %s on the stream", ErrForked, e.Seq, head.CID, cid))
		}
		return nil
	}
	if e.Seq > head.Seq+1 {
		if head, err = f.fill(ctx, org, head, e.Seq-1); err != nil {
			return err
		}
	}
	return f.next(ctx, org, head, &e.Committed, cid)
}

// CatchUp applies every commit org's host holds past the head: what a
// follower runs for the orgs it knows when it starts, since nothing on the
// stream tells it what it missed while it was down.
func (f *Follower) CatchUp(ctx context.Context, org string) error {
	unlock := f.lock(org)
	defer unlock()
	head, err := f.head(ctx, org)
	if err != nil {
		return err
	}
	_, err = f.fill(ctx, org, head, -1)
	return err
}

// fill takes commits from the source after head, up to and including until
// (to the end when until < 0), and returns the new head. The source must
// serve every one whole: a redaction from it is a seq the follower cannot
// verify, and stops the fill there.
func (f *Follower) fill(ctx context.Context, org string, head Head, until int64) (Head, error) {
	if f.Source == nil {
		if until < 0 {
			return head, nil
		}
		return head, fmt.Errorf("%w: %s seq %d to %d, and there is no source", ErrGap, org, head.Seq+1, until)
	}
	for until < 0 || head.Seq < until {
		page, err := f.Source.Commits(ctx, org, head.Seq)
		if err != nil {
			return head, fmt.Errorf("fill %s after seq %d: %w", org, head.Seq, err)
		}
		progressed := false
		for i := range page {
			p := &page[i]
			if p.DID != org || p.Seq <= head.Seq {
				continue
			}
			if until >= 0 && head.Seq >= until {
				break
			}
			if p.Seq != head.Seq+1 {
				return head, fmt.Errorf("%w: %s's host skipped from seq %d to %d", ErrGap, org, head.Seq, p.Seq)
			}
			if p.Redacted {
				return head, fmt.Errorf("%w: %s's host serves seq %d redacted; a follower must read it whole (FEED_READER_DIDS)", ErrGap, org, p.Seq)
			}
			cid, err := f.verify(ctx, &p.Committed)
			if err != nil {
				return head, fmt.Errorf("from %s's host: %w", org, err)
			}
			if err := f.next(ctx, org, head, &p.Committed, cid); err != nil {
				return head, err
			}
			head = Head{Seq: p.Seq, CID: cid}
			progressed = true
		}
		if !progressed {
			if until < 0 {
				return head, nil
			}
			return head, fmt.Errorf("%w: %s seq %d to %d: %w", ErrGap, org, head.Seq+1, until, errNotServed)
		}
	}
	return head, nil
}

// next takes c, verified with CID cid, as the commit after head: it must name
// head as prev, or the org's key signed two logs. A private control opening
// reaches Apply withheld (decision 47).
func (f *Follower) next(ctx context.Context, org string, head Head, c *repo.Committed, cid string) error {
	if c.Prev != head.CID {
		return f.halt(ctx, org, head, fmt.Errorf("%w: seq %d names prev %s, but seq %d is %s", ErrForked, c.Seq, c.Prev, head.Seq, head.CID))
	}
	if f.Apply != nil {
		applied := c
		if Private(c) {
			w := Withheld(c)
			applied = &w
		}
		if err := f.Apply(ctx, applied); err != nil {
			return fmt.Errorf("apply %s seq %d: %w", org, c.Seq, err)
		}
	}
	return f.heads().SetHead(ctx, org, Head{Seq: c.Seq, CID: cid})
}

// verify checks c on its own, as the commit after whatever its prev names:
// everything but where it sits in the log, which the caller checks against
// the head. It asks Keys again once before refusing, in case the org rotated.
func (f *Follower) verify(ctx context.Context, c *repo.Committed) (string, error) {
	var lastErr error
	for _, refresh := range []bool{false, true} {
		keys, err := f.Keys.Keys(ctx, c.DID, refresh)
		if err != nil {
			return "", fmt.Errorf("keys of %s: %w", c.DID, err)
		}
		cid, err := repo.VerifyNext(c.DID, c.Seq-1, c.Prev, c, keys)
		if err == nil {
			return cid, nil
		}
		lastErr = err
	}
	return "", fmt.Errorf("%w: %s %v", ErrUnverified, c.DID, lastErr)
}

// halt halts org at head for err, and keeps it with the head so a restart
// does not forget it.
func (f *Follower) halt(ctx context.Context, org string, head Head, err error) error {
	f.mu.Lock()
	if f.halted == nil {
		f.halted = map[string]error{}
	}
	f.halted[org] = err
	f.mu.Unlock()
	head.Halted = err.Error()
	if serr := f.heads().SetHead(ctx, org, head); serr != nil {
		return errors.Join(err, fmt.Errorf("record the halt: %w", serr))
	}
	return err
}

// head is org's head, or ErrHalted if the follower halted it, in this process
// or before a restart.
func (f *Follower) head(ctx context.Context, org string) (Head, error) {
	if err := f.Halted(org); err != nil {
		return Head{}, fmt.Errorf("%w: %v", ErrHalted, err)
	}
	h, err := f.heads().Head(ctx, org)
	if err != nil {
		return Head{}, err
	}
	if h.Halted != "" {
		return Head{}, fmt.Errorf("%w: %s", ErrHalted, h.Halted)
	}
	return h, nil
}

func (f *Follower) heads() Heads {
	if f.Heads != nil {
		return f.Heads
	}
	f.init.Do(func() { f.mem = &MemoryHeads{} })
	return f.mem
}

// lock takes org's lock. The lock is kept only while someone holds or waits
// for it, so orgs named by junk leave nothing behind.
func (f *Follower) lock(org string) func() {
	f.mu.Lock()
	if f.locks == nil {
		f.locks = map[string]*orgLock{}
	}
	l := f.locks[org]
	if l == nil {
		l = &orgLock{}
		f.locks[org] = l
	}
	l.users++
	f.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		f.mu.Lock()
		if l.users--; l.users == 0 {
			delete(f.locks, org)
		}
		f.mu.Unlock()
	}
}

// MemoryHeads keeps heads in memory.
type MemoryHeads struct {
	mu    sync.Mutex
	heads map[string]Head
}

// Head implements Heads.
func (m *MemoryHeads) Head(_ context.Context, org string) (Head, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.heads[org], nil
}

// SetHead implements Heads.
func (m *MemoryHeads) SetHead(_ context.Context, org string, h Head) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.heads == nil {
		m.heads = map[string]Head{}
	}
	m.heads[org] = h
	return nil
}
