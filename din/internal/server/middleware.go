package server

import (
	"crypto/x509"
	"hash/fnv"
	"math"
	"net"
	"net/http"
	"runtime/debug"
	"slices"
	"strconv"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/rs/zerolog"
	"golang.org/x/time/rate"
)

// httpHandlerPanics counts panics recovered in an HTTP handler (returned as 500).
var httpHandlerPanics = promauto.NewCounter(prometheus.CounterOpts{
	Name: "din_http_handler_panics_total",
	Help: "Panics recovered in an HTTP handler and returned as 500.",
})

// recoverMiddleware turns a panic in any downstream handler into a logged 500 plus a
// metric, rather than net/http's default — which dumps the stack to stderr outside the
// structured log and drops the connection with no response. Apply it as the OUTERMOST
// wrapper so it also covers the auth / rate-limit / max-bytes middleware.
func recoverMiddleware(logger zerolog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					httpHandlerPanics.Inc()
					logger.Error().Interface("panic", rec).Str("path", r.URL.Path).
						Str("remote", r.RemoteAddr).Bytes("stack", debug.Stack()).
						Msg("recovered from panic in HTTP handler")
					http.Error(w, "internal server error", http.StatusInternalServerError)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// NotARelayMessage is the 403 body for a client certificate that names no
// relay DID. Connection-license certificates (a hex license address in the CN)
// took this port until din retired license ingest: v2 nodes take events only
// from relays, which sign them and write under a did:dimo grant.
const NotARelayMessage = "this certificate names no relay DID: din takes events only from relays, " +
	"whose certificate carries the relay's DID as a URI SAN and who send signed CloudEvents " +
	"(connection-license ingest is retired; see docs/2026-10-24-sources.md in did-directory)"

// RefusalHeader says what a 400 or 403 on the connection port is about, so a
// relay can tell one vehicle's missing grant, whose events it drops, from a
// refusal of the relay itself, which must never cost it a backlog.
const RefusalHeader = "X-Dimo-Refusal"

// Values of RefusalHeader. RefusalGrant is followed by ":" and the org host's
// code, as in "grant:not_covered".
const (
	RefusalRelay     = "relay"
	RefusalSignature = "signature"
	RefusalEvent     = "event"
	RefusalGrant     = "grant"
)

// NoticeHeader is on a 200 whose events din took although their sender should
// change something.
const NoticeHeader = "X-Dimo-Notice"

// NoticeTimeCut says that an event's time was finer than din stores
// (ingest.StoredTime), so its signature can't be verified from the stored event.
const NoticeTimeCut = "time-cut"

// certSourceHandler extracts the relay DID from the verified client
// certificate (see certSource) and injects it into the request context. A
// certificate without one is refused with 403, and so is a DID that is not in
// allowed when allowed is not empty, before the body is read.
func certSourceHandler(allowed []string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
			CountAdmit(OutcomeNotRelay)
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		source, ok := certSource(r.TLS.VerifiedChains[0][0])
		if !ok {
			CountAdmit(OutcomeNotRelay)
			w.Header().Set(RefusalHeader, RefusalRelay)
			http.Error(w, NotARelayMessage, http.StatusForbidden)
			return
		}
		if len(allowed) > 0 && !slices.Contains(allowed, source) {
			CountAdmit(OutcomeForbidden)
			w.Header().Set(RefusalHeader, RefusalRelay)
			http.Error(w, "this node does not accept this relay", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(WithSource(r.Context(), source)))
	})
}

// certSource is the relay a client certificate names: its did: URI SAN
// (docs/2026-10-24-sources.md in did-directory). ok is false when the
// certificate has none.
func certSource(leaf *x509.Certificate) (string, bool) {
	for _, u := range leaf.URIs {
		if u.Scheme == "did" && u.Opaque != "" {
			return u.String(), true
		}
	}
	return "", false
}

// maxBytesMiddleware caps request body reads at limit bytes using
// http.MaxBytesReader; handlers reading past the limit get an
// *http.MaxBytesError.
func maxBytesMiddleware(limit int64) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, limit)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// limiterMaxKeys bounds the per-remote bucket map across all shards. A
// device fleet churning source IPs (or an adversary spraying keys) must
// not grow process memory without bound.
const limiterMaxKeys = 100_000

// limiterShards splits the key space so eviction — an O(shard-size) walk
// under that shard's lock — never stalls more than 1/64th of traffic, and
// walks ~1.5k entries instead of 100k.
const limiterShards = 64

// remoteLimiter holds one token bucket per remote key, sharded by key
// hash, bounded at limiterMaxKeys entries total.
type remoteLimiter struct {
	shards [limiterShards]limiterShard
	rps    rate.Limit
	burst  int
}

type limiterShard struct {
	mu       sync.Mutex
	limiters map[string]*rate.Limiter
}

func newRemoteLimiter(rps float64, burst int) *remoteLimiter {
	l := &remoteLimiter{rps: rate.Limit(rps), burst: burst}
	for i := range l.shards {
		l.shards[i].limiters = map[string]*rate.Limiter{}
	}
	return l
}

func (l *remoteLimiter) shard(key string) *limiterShard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &l.shards[h.Sum32()%limiterShards]
}

func (l *remoteLimiter) allow(key string) bool {
	s := l.shard(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	lim, ok := s.limiters[key]
	if !ok {
		if len(s.limiters) >= limiterMaxKeys/limiterShards {
			s.evictLocked(l.burst)
		}
		lim = rate.NewLimiter(l.rps, l.burst)
		s.limiters[key] = lim
	}
	return lim.Allow()
}

// evictLocked drops idle entries from one shard. A bucket refilled to full
// burst behaves identically to a brand-new limiter, so removing it changes
// nothing for that remote. If every bucket is hot (pathological key
// cardinality), arbitrary entries go anyway — bounded memory beats perfect
// fairness; the affected remotes merely regain a fresh burst.
func (s *limiterShard) evictLocked(burst int) {
	for key, lim := range s.limiters {
		if lim.Tokens() >= float64(burst) {
			delete(s.limiters, key)
		}
	}
	max := limiterMaxKeys / limiterShards
	if len(s.limiters) < max {
		return
	}
	dropped := 0
	for key := range s.limiters {
		delete(s.limiters, key)
		dropped++
		if dropped >= max/10 {
			break
		}
	}
}

// rateLimitMiddleware enforces a per-remote token bucket keyed by keyFn,
// answering 429 with Retry-After (the time one token takes to refill, at
// least a second) when the bucket is empty. onLimited, when non-nil, is
// called for each refused request. rps <= 0 disables limiting.
func rateLimitMiddleware(rps float64, burst int, keyFn func(*http.Request) string, onLimited func()) func(http.Handler) http.Handler {
	if rps <= 0 {
		return func(next http.Handler) http.Handler { return next }
	}
	if burst <= 0 {
		burst = int(math.Ceil(rps))
		if burst < 1 {
			burst = 1
		}
	}
	limiter := newRemoteLimiter(rps, burst)
	retryAfter := strconv.Itoa(max(1, int(math.Ceil(1/rps))))
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !limiter.allow(keyFn(r)) {
				if onLimited != nil {
					onLimited()
				}
				w.Header().Set("Retry-After", retryAfter)
				http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// remoteIPKey keys rate limiting on the remote host address.
func remoteIPKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// CertSourceKey keys per-relay limits (the rate limiter, the body budget's
// per-source share) on the client certificate's relay DID so each relay gets
// its own bucket; falls back to the remote IP when there is no verified chain
// or the certificate names no DID (it is refused anyway).
func CertSourceKey(r *http.Request) string {
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.VerifiedChains[0]) > 0 {
		if source, ok := certSource(r.TLS.VerifiedChains[0][0]); ok {
			return source
		}
	}
	return remoteIPKey(r)
}
