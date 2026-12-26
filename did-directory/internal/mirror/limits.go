package mirror

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/internal/httpmw"
)

// What verified reads may cost. Anybody can ask for a DID that does not exist, or
// for the latest of one with a long log, and one client must not keep the others
// from being served.

const (
	// maxReplays is how many replays are under way at a time, and maxPerClient how
	// many of them one client may have begun.
	maxReplays   = 8
	maxPerClient = 2
	// maxReplayBytes is how many bytes the replays under way may have taken in
	// together, and maxClientBytes how many of them those of one client. The longest
	// log allowed is 16 MiB, and most are a few kilobytes.
	maxReplayBytes = 64 << 20
	maxClientBytes = 32 << 20
	// maxWait is how long a read waits, all in all, until there is room for it.
	maxWait = time.Second
	// A client may ask for replaysPerSecond new replays, and for replayBurst at
	// once. Each is a few requests to the upstream, which counts them all for the
	// mirror's one address.
	replaysPerSecond = 10
	replayBurst      = 20
	// maxClients is how many clients are counted at a time.
	maxClients = 50_000
)

var (
	// errBusy means that there was no room for a read in time.
	errBusy = errors.New("too many reads are being verified")
	// errTooLarge means that a read alone needs more than its client may have.
	errTooLarge = errors.New("the logs that it needs are more than the mirror takes in for one client")
	// errTooOften means that a client asked for too many replays.
	errTooOften = errors.New("the client asked for too many reads to be verified")
)

// room is what replays take up.
type room struct {
	places int
	bytes  int64
}

func (r room) plus(o room) room  { return room{r.places + o.places, r.bytes + o.bytes} }
func (r room) minus(o room) room { return room{r.places - o.places, r.bytes - o.bytes} }
func (r room) within(places int, bytes int64) bool {
	return r.places <= places && r.bytes <= bytes
}

// limits is the room that replays have, and the reads that wait for some.
type limits struct {
	rate *httpmw.KeyedLimiter // of new replays, by client

	mu      sync.Mutex
	taken   room
	by      map[string]room // what each client has taken, if anything
	waiting []*waiter       // in the order they came
}

type waiter struct {
	client string
	need   room
	given  chan struct{} // closed once it has what it needs
}

func newLimits() *limits {
	return &limits{rate: httpmw.NewKeyedLimiter(replaysPerSecond, replayBurst, maxClients), by: map[string]room{}}
}

// take takes room for client if there is enough. The caller holds mu.
func (l *limits) take(client string, need room) bool {
	taken, by := l.taken.plus(need), l.by[client].plus(need)
	if !taken.within(maxReplays, maxReplayBytes) || !by.within(maxPerClient, maxClientBytes) {
		return false
	}
	l.taken, l.by[client] = taken, by
	return true
}

// ask takes room for client, and returns nil, or puts it into the queue.
func (l *limits) ask(client string, need room) *waiter {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.take(client, need) {
		return nil
	}
	w := &waiter{client: client, need: need, given: make(chan struct{})}
	l.waiting = append(l.waiting, w)
	return w
}

// giveUp takes w out of the queue. It reports false if w was given its room before
// that, which is then the caller's.
func (l *limits) giveUp(w *waiter) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	i := slices.Index(l.waiting, w)
	if i < 0 {
		return false
	}
	l.waiting = slices.Delete(l.waiting, i, i+1)
	return true
}

// give takes back what client had, and hands it on to those in the queue that it is
// enough for, first come first served. Nobody else is woken: whoever wakes has its
// room already. So none is lost either, when a read gives up at the same moment.
func (l *limits) give(client string, had room) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.taken = l.taken.minus(had)
	if l.by[client] = l.by[client].minus(had); l.by[client] == (room{}) {
		delete(l.by, client)
	}
	l.waiting = slices.DeleteFunc(l.waiting, func(w *waiter) bool {
		if !l.take(w.client, w.need) {
			return false
		}
		close(w.given)
		return true
	})
}

// share is the room of one replay. It is used by one goroutine.
type share struct {
	of       *limits
	client   string
	has      room
	patience time.Duration // how much longer it may wait
}

func (l *limits) share(client string) *share {
	return &share{of: l, client: client, patience: maxWait}
}

// take takes more room, and waits for it as long as the replay may. A replay that
// waits keeps what it has, so two can wait for each other. Both have ended when
// their time is up, and gave back all they had.
func (s *share) take(ctx context.Context, need room) error {
	if s.has.bytes+need.bytes > maxClientBytes {
		return errTooLarge
	}
	if w := s.of.ask(s.client, need); w != nil && !s.wait(ctx, w) {
		return errBusy
	}
	s.has = s.has.plus(need)
	return nil
}

// wait reports whether w was given its room in time.
func (s *share) wait(ctx context.Context, w *waiter) bool {
	began := time.Now()
	ctx, cancel := context.WithTimeout(ctx, s.patience)
	defer cancel()
	select {
	case <-w.given:
	case <-ctx.Done():
		if s.of.giveUp(w) {
			return false
		}
	}
	s.patience -= time.Since(began)
	return true
}

// give gives back all that the replay has.
func (s *share) give() {
	s.of.give(s.client, s.has)
	s.has = room{}
}

// reader returns r, but for that room is taken for each byte read from it.
func (s *share) reader(ctx context.Context, r io.Reader) io.Reader {
	return &chargedReader{r, ctx, s}
}

type chargedReader struct {
	io.Reader
	ctx   context.Context
	share *share
}

func (r *chargedReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if full := r.share.take(r.ctx, room{bytes: int64(n)}); full != nil {
		return 0, full
	}
	return n, err
}
