package admit

import (
	"context"
	"fmt"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// The upstream pace. din reaches the directory and the org host on their
// public URLs, through Cloudflare and Traefik's rate limit, which counts per
// client IP (100/s average, burst 300), and every caller on the node shares
// one egress IP. Past that limit calls come back 429, which fails the whole
// batch with a 503; pacing below it keeps admissions answering instead.
const (
	// UpstreamRate and UpstreamBurst are the pace of all of din's calls
	// together: 80/s leaves room for the node's other callers, and a burst
	// of 200 lets a cold batch start at once without draining Traefik's 300.
	UpstreamRate  = 80
	UpstreamBurst = 200
	// SourceRate and SourceBurst are one relay's share of that pace, so a
	// relay sending cold batches back to back cannot use it all up and
	// stall every other relay's admission.
	SourceRate  = UpstreamRate / 4
	SourceBurst = 50
	// maxPacedSources bounds the relays the pacer tracks.
	maxPacedSources = 10_000
)

// Pacer paces din's directory and org host calls: each call first takes a
// turn from its relay's share, then from the pace of all relays together.
// The relay is the source Admit put in the context; a call without one takes
// only the global turn. It is safe for concurrent use.
type Pacer struct {
	global  *rate.Limiter
	sources *sourceLimiters
}

// NewPacer paces all calls at globalRate (burst globalBurst) and each
// source's at sourceRate (burst sourceBurst), tracking at most maxSources
// sources.
func NewPacer(globalRate rate.Limit, globalBurst int, sourceRate rate.Limit, sourceBurst, maxSources int) *Pacer {
	return &Pacer{
		global: rate.NewLimiter(globalRate, globalBurst),
		sources: &sourceLimiters{
			limit: sourceRate, burst: sourceBurst, max: max(1, maxSources),
			m: map[string]*rate.Limiter{}, now: time.Now,
		},
	}
}

// newDefaultPacer is the pacer New gives an Admitter.
func newDefaultPacer() *Pacer {
	return NewPacer(UpstreamRate, UpstreamBurst, SourceRate, SourceBurst, maxPacedSources)
}

// wait takes one call's turn, or fails with ErrUnavailable when the wait
// would outlast ctx. A nil Pacer does not pace.
func (p *Pacer) wait(ctx context.Context) error {
	if p == nil {
		return nil
	}
	if source, ok := ctx.Value(sourceKey{}).(string); ok {
		if err := p.sources.get(source).Wait(ctx); err != nil {
			return fmt.Errorf("%w: upstream rate limit for %s: %w", ErrUnavailable, source, err)
		}
	}
	if err := p.global.Wait(ctx); err != nil {
		return fmt.Errorf("%w: upstream rate limit: %w", ErrUnavailable, err)
	}
	return nil
}

type sourceKey struct{}

// withSource records the relay a request's calls are paced for.
func withSource(ctx context.Context, source string) context.Context {
	return context.WithValue(ctx, sourceKey{}, source)
}

// sourceLimiters is a token bucket per source, bounded like
// httpmw.KeyedLimiter: when full, buckets that have refilled to their burst
// go first (dropping one changes nothing for its source), then a tenth of
// the rest.
type sourceLimiters struct {
	limit rate.Limit
	burst int
	max   int
	now   func() time.Time

	mu sync.Mutex
	m  map[string]*rate.Limiter
}

func (s *sourceLimiters) get(source string) *rate.Limiter {
	s.mu.Lock()
	defer s.mu.Unlock()
	if lim, ok := s.m[source]; ok {
		return lim
	}
	if len(s.m) >= s.max {
		now := s.now()
		for k, lim := range s.m {
			if lim.TokensAt(now) >= float64(s.burst) {
				delete(s.m, k)
			}
		}
		if len(s.m) >= s.max {
			target := s.max - max(1, s.max/10)
			for k := range s.m {
				if len(s.m) <= target {
					break
				}
				delete(s.m, k)
			}
		}
	}
	lim := rate.NewLimiter(s.limit, s.burst)
	s.m[source] = lim
	return lim
}

func (s *sourceLimiters) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}
