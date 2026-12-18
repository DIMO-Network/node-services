package app

import (
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/DIMO-Network/node-services/vt/internal/auth"
	"github.com/gofiber/fiber/v2"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// maxRateLimitedCallers bounds how many callers the API limiter tracks.
const maxRateLimitedCallers = 50_000

var apiRateLimitedTotal = promauto.NewCounter(prometheus.CounterOpts{
	Name: "vt_api_rate_limited_total",
	Help: "Webhook API requests refused (429) by the per-caller rate limit.",
})

// apiRateLimit limits the routes after it per caller: the DID auth.Middleware
// verified, so it must be installed after that middleware, or the client
// address when there is none. perSecond requests a second with bursts of
// burst; over that is 429 with Retry-After. perSecond <= 0 turns it off.
//
// c.IP() is the TCP peer: the app sets no ProxyHeader, so a client cannot
// choose its address. Behind the ingress that is the ingress pod, which is
// why the caller's DID, not the address, is what separates callers.
func apiRateLimit(perSecond float64, burst int) fiber.Handler {
	cfg := httpmw.RateLimit{PerSecond: perSecond, Burst: burst}
	if cfg.Off() {
		return func(c *fiber.Ctx) error { return c.Next() }
	}
	limiter := httpmw.NewKeyedLimiter(perSecond, max(1, burst), maxRateLimitedCallers)
	retryAfter := cfg.RetryAfter()
	return func(c *fiber.Ctx) error {
		caller, _ := auth.Caller(c)
		if !limiter.Allow(httpmw.CallerOrAddrKey(caller, c.IP())) {
			apiRateLimitedTotal.Inc()
			c.Set(fiber.HeaderRetryAfter, retryAfter)
			return fiber.NewError(fiber.StatusTooManyRequests, "too many requests, retry shortly")
		}
		return c.Next()
	}
}
