package httpmw

import (
	"context"
	"net/http"
	"time"

	"golang.org/x/sync/semaphore"
)

// bodyBudgetWait is how long an arriving request may wait for budget before
// being shed: long enough to absorb a micro-burst, short enough that a pile of
// large bodies sheds load instead of stacking goroutines.
const bodyBudgetWait = 100 * time.Millisecond

// BodyBudget bounds the request-body bytes in flight across the process. A
// handler that reads a whole body into memory can hold up to its body cap per
// request, so a burst of large posts can exhaust the pod's memory even when
// each request is within its per-client rate limit. Each request is charged
// its declared Content-Length (its body cap when the length is unknown or
// over the cap) for as long as its handler runs.
type BodyBudget struct {
	sem      *semaphore.Weighted // nil = disabled
	total    int64
	onReject func()
}

// NewBodyBudget returns a budget of total bytes. total <= 0 disables it.
// onReject, which may be nil, runs on each shed request.
func NewBodyBudget(total int64, onReject func()) *BodyBudget {
	if total <= 0 {
		return &BodyBudget{}
	}
	return &BodyBudget{sem: semaphore.NewWeighted(total), total: total, onReject: onReject}
}

// Total is the budget's size in bytes; 0 when it is disabled.
func (b *BodyBudget) Total() int64 { return b.total }

// charge is what a request holds: its Content-Length when that is known (0 is
// a known empty body; the server reports an unknown length as -1) and within
// maxBody, else maxBody, never less than 1 nor more than the whole budget (a
// larger charge could never be admitted).
func (b *BodyBudget) charge(contentLength, maxBody int64) int64 {
	c := maxBody
	if contentLength >= 0 && contentLength <= maxBody {
		c = contentLength
	}
	return max(1, min(c, b.total))
}

// Middleware charges each request against the budget while next runs. A
// request that cannot get its charge within 100 ms is 429 with Retry-After: 1.
// A nil or disabled budget passes every request through.
func (b *BodyBudget) Middleware(maxBody int64) func(http.Handler) http.Handler {
	if b == nil || b.sem == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := b.charge(r.ContentLength, maxBody)
			ctx, cancel := context.WithTimeout(r.Context(), bodyBudgetWait)
			err := b.sem.Acquire(ctx, n)
			cancel()
			if err != nil {
				if b.onReject != nil {
					b.onReject()
				}
				w.Header().Set("Retry-After", "1")
				http.Error(w, "server is at its in-flight body limit; retry shortly", http.StatusTooManyRequests)
				return
			}
			defer b.sem.Release(n)
			next.ServeHTTP(w, r)
		})
	}
}
