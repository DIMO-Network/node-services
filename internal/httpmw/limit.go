package httpmw

import (
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// maxLimitedKeys bounds how many callers a RateLimit tracks at once.
const maxLimitedKeys = 50_000

// RateLimit is a per-caller request limit: PerSecond requests a second with
// bursts of Burst, per key. The buckets live in this process, so the limit is
// per pod.
type RateLimit struct {
	PerSecond float64
	Burst     int
	// Key names the authenticated caller of r, such as a verified token's
	// subject, or "" when there is none; then the client address keys the
	// request (RemoteIP, by LimitKey). Run the middleware after whatever
	// verifies the caller, never before: a key from an unverified token would
	// let a client pick a fresh bucket per request.
	Key func(r *http.Request) string
	// Reject writes the 429 response. Retry-After is already set. Nil writes
	// a plain-text body.
	Reject func(w http.ResponseWriter, r *http.Request)
}

// Off reports whether the limit is disabled (PerSecond <= 0).
func (l RateLimit) Off() bool { return l.PerSecond <= 0 }

// RetryAfter is the Retry-After value, in whole seconds, a rejected caller
// gets: the time one token takes to refill, at least a second.
func (l RateLimit) RetryAfter() string {
	if l.PerSecond <= 0 {
		return "1"
	}
	return strconv.Itoa(max(1, int(math.Ceil(1/l.PerSecond))))
}

// Middleware enforces the limit. Callers with a Key are counted by it and the
// rest by client address, in separate namespaces so neither can land in the
// other's bucket. Over the limit is 429 with Retry-After. An Off limit passes
// every request through.
func (l RateLimit) Middleware() func(http.Handler) http.Handler {
	if l.Off() {
		return func(next http.Handler) http.Handler { return next }
	}
	limiter := NewKeyedLimiter(l.PerSecond, max(1, l.Burst), maxLimitedKeys)
	retryAfter := l.RetryAfter()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !limiter.Allow(l.key(r)) {
				w.Header().Set("Retry-After", retryAfter)
				if l.Reject != nil {
					l.Reject(w, r)
					return
				}
				http.Error(w, "too many requests, retry shortly", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (l RateLimit) key(r *http.Request) string {
	caller := ""
	if l.Key != nil {
		caller = l.Key(r)
	}
	return CallerOrAddrKey(caller, RemoteIP(r))
}

// CallerOrAddrKey is the limiter key for a request: the authenticated
// caller's when there is one, else the client address's (by LimitKey), in
// separate namespaces so neither can land in the other's bucket. It is for
// servers that are not net/http (Fiber) and so cannot use Middleware.
func CallerOrAddrKey(caller, ip string) string {
	if caller != "" {
		return "caller:" + caller
	}
	return "addr:" + LimitKey(ip)
}

// ParseRateLimit reads a requests-per-second and burst pair from env-style
// strings. An empty value takes its default; perSecond "0" turns the limit
// off; a burst below one request is raised to max(1, 2×perSecond).
// Anything negative or malformed is an error, so a typo fails at startup
// instead of silently turning the limit off.
func ParseRateLimit(perSecond, burst string, defPerSecond float64, defBurst int) (float64, int, error) {
	rps := defPerSecond
	if v := strings.TrimSpace(perSecond); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil || f < 0 || math.IsInf(f, 0) || math.IsNaN(f) {
			return 0, 0, fmt.Errorf("rate limit must be 0 (off) or a positive number of requests per second, got %q", perSecond)
		}
		rps = f
	}
	b := defBurst
	if v := strings.TrimSpace(burst); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return 0, 0, fmt.Errorf("rate limit burst must be a whole number of requests, 0 or more, got %q", burst)
		}
		b = n
	}
	if b < 1 {
		b = max(1, int(math.Ceil(2*rps)))
	}
	return rps, b, nil
}

// ParsePrefix reads a CIDR, or a bare address as a single-address prefix.
func ParsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// ParseTrustedProxies reads a comma-separated list of CIDRs or addresses: the
// peers whose X-Forwarded-For ClientIP believes. Empty is none.
func ParseTrustedProxies(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for p := range strings.SplitSeq(list, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		prefix, err := ParsePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("trusted proxies must be CIDRs or IP addresses, got %q", p)
		}
		out = append(out, prefix)
	}
	return out, nil
}
