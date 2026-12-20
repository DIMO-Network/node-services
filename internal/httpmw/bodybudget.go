package httpmw

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
)

// bodyBudgetWait is how long a request may wait for budget, on arrival or for
// a chunk of body it has read, before being shed: long enough to absorb a
// micro-burst, short enough that a pile of large bodies sheds load instead of
// stacking goroutines.
const bodyBudgetWait = 100 * time.Millisecond

// admissionCharge is the most a request is charged before any of its body
// arrives. The rest is charged as it is read, so a sender that declares a
// large Content-Length and then stalls holds only this much.
const admissionCharge = 64 << 10

// ErrBodyBudget is what a budgeted request body's Read returns when bytes it
// read could not get budget within 100 ms. Handlers answer it like a shed
// request: 429 with Retry-After: 1. Once returned, every later Read returns it
// too.
var ErrBodyBudget = errors.New("server is at its in-flight body limit; retry shortly")

// BodyBudget bounds the request-body bytes in flight across the process. A
// handler that reads a whole body into memory can hold up to its body cap per
// request, so a burst of large posts can exhaust the pod's memory even when
// each request is within its per-client rate limit.
//
// A request is charged a small admission charge (64 KiB, less when its body is
// known to be smaller) before its handler runs, then each chunk of body as the
// handler reads it, and holds all of it until the handler returns, panics
// included. With WithPerKeyCap, the requests that share a key (one relay) are
// also capped together, so one source cannot hold the whole budget.
type BodyBudget struct {
	sem      *semaphore.Weighted // nil = disabled
	total    int64
	onReject func()

	key    func(*http.Request) string // nil = no per-key cap
	keyCap int64

	mu   sync.Mutex
	keys map[string]*keyShare // live keys only; an entry goes at zero requests
}

// keyShare is one key's slice of the budget and the requests using it.
type keyShare struct {
	sem  *semaphore.Weighted
	refs int
}

// BodyBudgetOption configures a BodyBudget.
type BodyBudgetOption func(*BodyBudget)

// WithPerKeyCap caps the bytes the requests sharing key(r) may hold together
// at limit, on top of the total. A request's own charge stops growing at the
// cap (as it stops at the total), so a single request is never shed by it,
// only a key's concurrent requests. A nil key or limit <= 0 leaves it off.
func WithPerKeyCap(key func(*http.Request) string, limit int64) BodyBudgetOption {
	return func(b *BodyBudget) {
		if key == nil || limit <= 0 {
			return
		}
		b.key, b.keyCap = key, limit
		b.keys = map[string]*keyShare{}
	}
}

// NewBodyBudget returns a budget of total bytes. total <= 0 disables it.
// onReject, which may be nil, runs once for each shed request, whether shed on
// arrival or part-way through its body.
func NewBodyBudget(total int64, onReject func(), opts ...BodyBudgetOption) *BodyBudget {
	if total <= 0 {
		return &BodyBudget{}
	}
	b := &BodyBudget{sem: semaphore.NewWeighted(total), total: total, onReject: onReject}
	for _, opt := range opts {
		opt(b)
	}
	return b
}

// Total is the budget's size in bytes; 0 when it is disabled.
func (b *BodyBudget) Total() int64 { return b.total }

// charge is a request's declared size: its Content-Length when that is known
// (0 is a known empty body; the server reports an unknown length as -1) and
// within maxBody, else maxBody, never less than 1 nor more than the whole
// budget (a larger charge could never be admitted).
func (b *BodyBudget) charge(contentLength, maxBody int64) int64 {
	c := maxBody
	if contentLength >= 0 && contentLength <= maxBody {
		c = contentLength
	}
	return max(1, min(c, b.total))
}

// Middleware charges each request against the budget while next runs: the
// admission charge first, then the body as next reads it. A request that
// cannot get its admission charge within 100 ms is 429 with Retry-After: 1;
// one that cannot get budget for body it read gets ErrBodyBudget from Read.
// Everything a request was charged is released when next returns or panics.
// A nil or disabled budget passes every request through.
func (b *BodyBudget) Middleware(maxBody int64) func(http.Handler) http.Handler {
	if b == nil || b.sem == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body := &budgetBody{ReadCloser: r.Body, b: b, ctx: r.Context(), limit: b.total}
			if b.key != nil {
				body.key = b.key(r)
				body.share = b.share(body.key)
				body.limit = min(body.limit, b.keyCap)
			}
			defer body.release()

			n := min(admissionCharge, b.charge(r.ContentLength, maxBody), body.limit)
			if err := body.acquire(n); err != nil {
				b.reject()
				w.Header().Set("Retry-After", "1")
				http.Error(w, ErrBodyBudget.Error(), http.StatusTooManyRequests)
				return
			}
			body.held = n
			r.Body = body
			next.ServeHTTP(w, r)
		})
	}
}

func (b *BodyBudget) reject() {
	if b.onReject != nil {
		b.onReject()
	}
}

// share returns key's share, creating it, and counts one more request on it.
func (b *BodyBudget) share(key string) *keyShare {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.keys[key]
	if !ok {
		s = &keyShare{sem: semaphore.NewWeighted(b.keyCap)}
		b.keys[key] = s
	}
	s.refs++
	return s
}

// unshare counts one request off key's share and drops the share at zero.
func (b *BodyBudget) unshare(key string, s *keyShare) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if s.refs--; s.refs == 0 {
		delete(b.keys, key)
	}
}

// budgetBody is a request body charged as it is read. The handler's goroutine
// reads it; release may run concurrently (a goroutine the handler leaked can
// still be reading), so held and done are under mu, which is never held
// across a read or a wait.
type budgetBody struct {
	io.ReadCloser
	b     *BodyBudget
	ctx   context.Context // the request's context, for waits inside Read
	key   string
	share *keyShare // nil without a per-key cap
	limit int64     // a request's charge never grows past this
	read  int64     // body bytes read so far; the reader's alone

	mu   sync.Mutex
	held int64 // charged against b.sem (and share)
	err  error // sticky ErrBodyBudget
	done bool  // released; charge nothing more
}

// acquire takes n from the key's share, then from the total, within one
// 100 ms wait; it takes neither on failure.
func (bb *budgetBody) acquire(n int64) error {
	ctx, cancel := context.WithTimeout(bb.ctx, bodyBudgetWait)
	defer cancel()
	if bb.share != nil {
		if err := bb.share.sem.Acquire(ctx, n); err != nil {
			return err
		}
	}
	if err := bb.b.sem.Acquire(ctx, n); err != nil {
		if bb.share != nil {
			bb.share.sem.Release(n)
		}
		return err
	}
	return nil
}

func (bb *budgetBody) give(n int64) {
	if n <= 0 {
		return
	}
	bb.b.sem.Release(n)
	if bb.share != nil {
		bb.share.sem.Release(n)
	}
}

// Read reads from the body, then charges what it read beyond what is already
// held (the admission charge covers the first bytes). Bytes are charged once
// they exist in memory, so a stalled sender holds only what it has sent.
func (bb *budgetBody) Read(p []byte) (int, error) {
	bb.mu.Lock()
	err := bb.err
	bb.mu.Unlock()
	if err != nil {
		return 0, err
	}

	n, err := bb.ReadCloser.Read(p)
	if n <= 0 {
		return n, err
	}
	bb.read += int64(n)

	bb.mu.Lock()
	need := min(bb.read, bb.limit) - bb.held
	done := bb.done
	bb.mu.Unlock()
	if done || need <= 0 {
		return n, err
	}

	if bb.acquire(need) != nil {
		bb.mu.Lock()
		bb.err = ErrBodyBudget
		bb.mu.Unlock()
		bb.b.reject()
		return 0, ErrBodyBudget
	}
	bb.mu.Lock()
	if bb.done { // released while we waited: hand it straight back
		bb.mu.Unlock()
		bb.give(need)
		return n, err
	}
	bb.held += need
	bb.mu.Unlock()
	return n, err
}

// release returns everything the request holds, and its place on its key's
// share. It runs once, from the middleware's defer.
func (bb *budgetBody) release() {
	bb.mu.Lock()
	n := bb.held
	bb.held = 0
	bb.done = true
	bb.mu.Unlock()
	bb.give(n)
	if bb.share != nil {
		bb.b.unshare(bb.key, bb.share)
	}
}
