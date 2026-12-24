package orghost

import (
	"math"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/internal/httpmw"
)

// Defaults for the rates at which registered nodes may call /authorize. One node
// may ask about 1,000 active cars, as many as DIMO's relay connects to one: each
// replica of its vt and its din, two of each, asks about every car once a minute.
//
// Each request can cost one read of the directory, which gives a client address
// DefaultRateLimitRPS, 200 a second, and a replica is one address: the nodes
// together get half, so this host's own issuers always have the other half.
const (
	DefaultNodeRatePerSecond     = 70
	DefaultNodeBurst             = 140
	DefaultAllNodesRatePerSecond = 100
	// maxLimitedNodes bounds the nodes a limiter keeps a bucket for.
	maxLimitedNodes = 10_000
)

// nodeLimits holds registered nodes to their rate on /authorize: each node to
// its own, whatever DIDs it calls as, and all of them to one total. This
// host's own issuers are never counted. Each replica counts by itself, as the
// directory counts each replica by itself.
type nodeLimits struct {
	node, logged *httpmw.KeyedLimiter
	all          *sharedLimiter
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
		all:    &sharedLimiter{rate: float64(all), burst: float64(2 * all)},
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
	if ok, wait := l.all.allow(node, now); !ok {
		return false, wait, true
	}
	return true, 0, false
}

// sharedLimiter is one rate many nodes share. While the rate lasts, whoever
// asks gets it. When it is spent, a node still gets its equal share of it, so a
// few nodes asking for all they may cannot shut the others out. Requests that
// pass on a share are owed by the common bucket, so the nodes together still
// get no more than the rate.
type sharedLimiter struct {
	rate, burst float64

	mu     sync.Mutex
	last   time.Time
	common float64 // tokens; below zero, what shares have borrowed
	shares map[string]*nodeShare
}

// nodeShare is what a node has left of its equal share.
type nodeShare struct {
	tokens float64
	seen   time.Time
}

// shareWindow is how long a node that has stopped asking still counts as one
// the rate is divided between.
const shareWindow = 10 * time.Second

func (l *sharedLimiter) allow(node string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last.IsZero() {
		l.last, l.common, l.shares = now, l.burst, map[string]*nodeShare{}
	}
	for n, s := range l.shares {
		if n != node && now.Sub(s.seen) > shareWindow {
			delete(l.shares, n)
		}
	}
	me, ok := l.shares[node]
	if !ok {
		me = &nodeShare{}
		l.shares[node] = me
	}
	me.seen = now
	share := l.rate / float64(len(l.shares)) // each node's, a second
	if passed := now.Sub(l.last).Seconds(); passed > 0 {
		l.common = min(l.burst, l.common+passed*l.rate)
		// A share holds at most a second's worth, so nodes that all start at
		// once cannot add up to a burst of their own.
		for _, s := range l.shares {
			s.tokens = min(max(1, share), s.tokens+passed*share)
		}
		l.last = now
	}
	if !ok {
		me.tokens = 1
	}
	if l.common < 1 && me.tokens < 1 {
		return false, time.Duration(math.Ceil((1 - me.tokens) / share * float64(time.Second)))
	}
	l.common--
	me.tokens = max(0, me.tokens-1)
	return true, 0
}

// nodeLimitedError refuses a registered node over its rate; it is answered 429
// with a Retry-After of wait.
type nodeLimitedError struct{ wait time.Duration }

func (*nodeLimitedError) Error() string { return "too many requests from this node, retry later" }

// limitNode spends one of node's requests to /authorize, or refuses it with a
// *nodeLimitedError. It says so in the log once a minute per node.
func (s *Server) limitNode(node string) error {
	now := s.repo.now()
	ok, wait, total := s.nodeLimits.allow(node, now)
	if ok {
		return nil
	}
	if s.nodeLimits.logged.AllowN(node, now, 1) {
		s.log.Warn().Str("node", node).Bool("all_nodes", total).Msg("registered node is over its rate on /authorize")
	}
	return &nodeLimitedError{wait: wait}
}
