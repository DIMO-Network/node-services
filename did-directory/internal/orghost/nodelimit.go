package orghost

import (
	"strconv"
	"time"

	"github.com/DIMO-Network/node-services/internal/httpmw"
	"github.com/gofiber/fiber/v2"
)

// Defaults for the rates at which registered nodes may call /authorize. Each
// request can cost one read of the directory, which gives a client address
// DefaultRateLimitRPS, 100 a second, and a replica is one address: the nodes
// together get half, so this host's own issuers always have the other half.
const (
	DefaultNodeRatePerSecond     = 20
	DefaultNodeBurst             = 40
	DefaultAllNodesRatePerSecond = 50
	// maxLimitedNodes bounds the nodes a limiter keeps a bucket for.
	maxLimitedNodes = 10_000
)

// nodeLimits holds registered nodes to their rate on /authorize: each node to
// its own, whatever DIDs it calls as, and all of them to one total. This
// host's own issuers are never counted. Each replica counts by itself, as the
// directory counts each replica by itself.
type nodeLimits struct {
	node, all, logged *httpmw.KeyedLimiter
}

// newNodeLimits takes the defaults for values below one: there is no turning
// the limits off.
func newNodeLimits(perSecond, burst, allPerSecond int) *nodeLimits {
	orDefault := func(v, d int) int {
		if v < 1 {
			return d
		}
		return v
	}
	all := orDefault(allPerSecond, DefaultAllNodesRatePerSecond)
	return &nodeLimits{
		node: httpmw.NewKeyedLimiter(float64(orDefault(perSecond, DefaultNodeRatePerSecond)), orDefault(burst, DefaultNodeBurst), maxLimitedNodes),
		// Two seconds' worth of burst, as the directory's own limit has.
		all:    httpmw.NewKeyedLimiter(float64(all), 2*all, 1),
		logged: httpmw.NewKeyedLimiter(1.0/60, 1, maxLimitedNodes),
	}
}

// allow spends one request of node's at now, or says how long until it would
// pass and whether it was the total that refused it. A node's own rate is
// checked first, so one over it takes nothing from the others.
func (l *nodeLimits) allow(node string, now time.Time) (ok bool, wait time.Duration, total bool) {
	if ok, wait := l.node.AllowNAfter(node, now, 1); !ok {
		return false, wait, false
	}
	if ok, wait := l.all.AllowNAfter("", now, 1); !ok {
		return false, wait, true
	}
	return true, 0, false
}

// limitNode refuses a registered node over its rate with 429 and Retry-After,
// before anything is evaluated. It says so in the log once a minute per node.
func (s *Server) limitNode(c *fiber.Ctx) error {
	node := callerNode(c)
	if node == "" {
		return c.Next()
	}
	now := s.repo.now()
	ok, wait, total := s.nodeLimits.allow(node, now)
	if ok {
		return c.Next()
	}
	if s.nodeLimits.logged.AllowN(node, now, 1) {
		s.log.Warn().Str("node", node).Bool("all_nodes", total).Msg("registered node is over its rate on /authorize")
	}
	c.Set(fiber.HeaderRetryAfter, strconv.Itoa(retryAfterSeconds(wait)))
	return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{
		"error": "too many requests from this node, retry later", "code": "too_many_requests",
	})
}
