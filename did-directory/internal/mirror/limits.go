package mirror

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// What verified reads may cost. Anybody can ask for a DID that does not exist, or
// for the latest of one with a long log, and one client must not keep the others
// from being served.

const (
	// maxReplays is how many replays are under way at a time, maxPerClient how many
	// of them one client may have begun, and placeWait how long a read waits until
	// there is room for its own.
	maxReplays   = 8
	maxPerClient = 2
	placeWait    = time.Second
	// maxReplayBytes is how many bytes the replays under way may have taken in
	// together. The longest log allowed is 16 MiB, and most are a few kilobytes.
	maxReplayBytes = 64 << 20
)

var (
	// errBusy means that a read got no place in time.
	errBusy = errors.New("too many reads are being verified")
	// errOverBudget means that a read needs more bytes than are left.
	errOverBudget = errors.New("the logs that it needs are more than the mirror takes in at a time")
)

// places are the places for replays.
type places struct {
	mu    sync.Mutex
	taken int
	by    map[string]int // how many each client has, if any
	freed chan struct{}  // closed when the next one is given back
}

func newPlaces() *places {
	return &places{by: map[string]int{}, freed: make(chan struct{})}
}

// take takes a place for client, to be given back. If there is none for it now it
// returns a channel that is closed when a place, anybody's, has been given back.
func (p *places) take(client string) (taken bool, freed <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.taken == maxReplays || p.by[client] == maxPerClient {
		return false, p.freed
	}
	p.taken++
	p.by[client]++
	return true, nil
}

func (p *places) give(client string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.taken--
	if p.by[client]--; p.by[client] == 0 {
		delete(p.by, client)
	}
	close(p.freed)
	p.freed = make(chan struct{})
}

// budget is how many bytes the replays under way may still take in.
type budget struct{ left atomic.Int64 }

// share is what one replay took of a budget. It is used by one goroutine.
type share struct {
	of   *budget
	took int64
}

// take takes n bytes, or none if fewer are left.
func (s *share) take(n int64) error {
	for {
		left := s.of.left.Load()
		if left < n {
			return errOverBudget
		}
		if s.of.left.CompareAndSwap(left, left-n) {
			s.took += n
			return nil
		}
	}
}

// give gives back all that was taken.
func (s *share) give() {
	s.of.left.Add(s.took)
	s.took = 0
}

// reader returns r, but for that each byte read from it is taken from the budget.
func (s *share) reader(r io.Reader) io.Reader { return &chargedReader{r, s} }

type chargedReader struct {
	io.Reader
	share *share
}

func (r *chargedReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if over := r.share.take(int64(n)); over != nil {
		return 0, over
	}
	return n, err
}
