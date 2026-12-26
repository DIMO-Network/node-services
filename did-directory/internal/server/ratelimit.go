package server

import (
	"net/netip"

	"github.com/DIMO-Network/node-services/did-directory/internal/config"
	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/gofiber/fiber/v2"
)

// maxRateLimitedClients bounds how many client addresses one limiter tracks.
const maxRateLimitedClients = 50_000

// clientIP is the request's client address: the TCP peer, or, when the peer
// is one of trusted, what its X-Forwarded-For names (httpmw.ClientAddr). The
// app sets no Fiber ProxyHeader, so c.IP() is the peer and a client cannot
// choose its own address.
func clientIP(c *fiber.Ctx, trusted []netip.Prefix) string {
	peer := c.IP()
	if len(trusted) == 0 {
		return peer
	}
	var xff []string
	for _, v := range c.Request().Header.PeekAll(fiber.HeaderXForwardedFor) {
		xff = append(xff, string(v))
	}
	return httpmw.ClientAddr(peer, xff, trusted)
}

// clientKey is what the client of a request is counted by: its address, or the /64
// of an IPv6 one, all of which one client can have (httpmw.LimitKey).
func clientKey(c *fiber.Ctx, trusted []netip.Prefix) string {
	return httpmw.CallerOrAddrKey("", clientIP(c, trusted))
}

// rateLimit limits the routes it guards per client (clientKey). Over the limit is 429 with Retry-After.
// A limit with PerSecond <= 0 passes every request through. Each call has its
// own buckets.
func rateLimit(l config.RateLimit, trusted []netip.Prefix) fiber.Handler {
	cfg := httpmw.RateLimit{PerSecond: l.PerSecond, Burst: l.Burst}
	if cfg.Off() {
		return func(c *fiber.Ctx) error { return c.Next() }
	}
	limiter := httpmw.NewKeyedLimiter(l.PerSecond, max(1, l.Burst), maxRateLimitedClients)
	retryAfter := cfg.RetryAfter()
	return func(c *fiber.Ctx) error {
		if !limiter.Allow(clientKey(c, trusted)) {
			c.Set(fiber.HeaderRetryAfter, retryAfter)
			return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
				"error": "too many requests, retry shortly",
			})
		}
		return c.Next()
	}
}
