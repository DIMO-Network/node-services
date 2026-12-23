// Package access answers whether a webhook's owner may be sent a vehicle's
// data: the question vt asks before it subscribes a vehicle and before every
// delivery.
//
// The org host decides. vt asks its POST /authorize, as its own DID, whether
// any grant gives the owner the abilities over the vehicle, and gets back the
// coverage: for each ability, the times of data the owner may read. A reading
// is the owner's to receive when its own timestamp falls inside those times,
// which is the rule dq applies to a query.
package access

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DIMO-Network/node-services/did-directory/pkg/delegation"
	"github.com/patrickmn/go-cache"
)

// Decision is the answer to one check.
type Decision int

const (
	// Denied: no grant gives the owner these abilities over the vehicle.
	Denied Decision = iota
	// Outside: the owner holds a grant, but not for this moment. The data is
	// timestamped outside the times the grant covers, or somebody else holds
	// the vehicle exclusively for now. The grant may cover later data.
	Outside
	// Allowed: the owner may be sent data timestamped at the time asked about.
	Allowed
)

func (d Decision) String() string {
	switch d {
	case Allowed:
		return "allowed"
	case Outside:
		return "outside"
	default:
		return "denied"
	}
}

// ErrUnavailable is wrapped by every error that means the org host gave no
// answer: it could not be reached, vt could not sign in, or the host refused
// vt itself. It says nothing about the owner, so a caller must not treat it
// as a denial.
var ErrUnavailable = errors.New("authorization unavailable")

// Refusal is the org host declining: no grant covers what was asked.
type Refusal struct {
	// Code is the host's reason, such as not_covered or exclusive_hold.
	Code    string
	Message string
}

func (r *Refusal) Error() string {
	return "not authorized: " + r.Message + " (" + r.Code + ")"
}

// codeExclusiveHold is the refusal for a vehicle somebody else holds
// exclusively for now, as a renter does for the length of a rental.
const codeExclusiveHold = "exclusive_hold"

// Authorizer finds what caller may do with vehicle. It returns the coverage
// of the grant that gives caller every one of abilities, a *Refusal when no
// grant does, or an error wrapping ErrUnavailable.
type Authorizer interface {
	Authorize(ctx context.Context, caller, vehicle string, abilities []string) (*delegation.Coverage, error)
}

// Defaults for Config. A grant answer is reused for a minute and a refusal
// for ten seconds, as din reuses them for a source's writes.
const (
	DefaultGrantTTL   = time.Minute
	DefaultRefusalTTL = 10 * time.Second
	DefaultErrorTTL   = 3 * time.Second
)

// Config says how long the Checker reuses each kind of answer.
type Config struct {
	// GrantTTL is how long a coverage is reused for one (owner, vehicle,
	// abilities). It is the bound on how late a revocation takes effect.
	GrantTTL time.Duration
	// RefusalTTL is the same for a refusal: how long a new grant can take to
	// be noticed.
	RefusalTTL time.Duration
	// ErrorTTL is how long a failure to get an answer is replayed without
	// asking again, so an org host outage is not met with a request per
	// evaluation. Negative disables it.
	ErrorTTL time.Duration
	// MaxWaiting is how many Checks may wait on slow questions at once while
	// the org host is hanging or limiting vt; zero means DefaultMaxWaiting. Keep
	// it under the number of messages handled at once (MAX_IN_FLIGHT), or
	// vehicles without an answer stop delivery for every vehicle.
	MaxWaiting int
}

// maxAskWait is how long a Check waits for an answer, counted from when the
// question was first asked, and askTimeout how long one request for it may
// take. A host that hangs on one vehicle would otherwise hold a delivery slot
// for each of that vehicle's messages, and with enough of them every slot.
// Past maxAskWait a message goes back to be delivered again, and the answer,
// when it comes, is remembered for it.
//
// That bounds one vehicle. For many, a Check waits past quickWait only while
// fewer than Config.MaxWaiting others do. That rule applies only when a wait is
// likely to be for nothing: a question went unanswered for all of maxAskWait
// within hungFor, or the host is limiting vt. A host that is merely slow is
// waited for.
const (
	quickWait  = 100 * time.Millisecond
	maxAskWait = 3 * time.Second
	hungFor    = 30 * time.Second
	askTimeout = 15 * time.Second
	// maxAsks bounds the requests open at once: one more gives up the oldest,
	// which nobody is waiting for any longer.
	maxAsks = 1000
	// DefaultMaxWaiting is half the default MAX_IN_FLIGHT.
	DefaultMaxWaiting = 25
)

// Checker asks an Authorizer and remembers its answers. Concurrent checks of
// one question ask it once.
type Checker struct {
	authorizer Authorizer
	cfg        Config
	cache      *cache.Cache
	maxWait    time.Duration
	// slow holds a token for each Check waiting past quickWait.
	slow chan struct{}

	mu   sync.Mutex
	asks map[string]*ask // every question without an answer
	open int             // requests in flight
	// hungAt is when a question last went unanswered for all of maxWait.
	hungAt time.Time
	pace   pace
}

// ask is a question put to the Authorizer. cov and err are set before done is
// closed.
type ask struct {
	key, owner, vehicle string
	abilities           []string

	started time.Time
	done    chan struct{}
	cov     *delegation.Coverage
	err     error

	// cancel ends the request in flight; nil while there is none.
	cancel context.CancelFunc
	sentAt time.Time
}

// NewChecker builds a Checker over a. Zero TTLs take the defaults.
func NewChecker(a Authorizer, cfg Config) *Checker {
	if cfg.GrantTTL <= 0 {
		cfg.GrantTTL = DefaultGrantTTL
	}
	if cfg.RefusalTTL <= 0 {
		cfg.RefusalTTL = DefaultRefusalTTL
	}
	if cfg.ErrorTTL == 0 {
		cfg.ErrorTTL = DefaultErrorTTL
	}
	if cfg.MaxWaiting <= 0 {
		cfg.MaxWaiting = DefaultMaxWaiting
	}
	return &Checker{
		slow:       make(chan struct{}, cfg.MaxWaiting),
		authorizer: a,
		cfg:        cfg,
		cache:      cache.New(cfg.GrantTTL, max(cfg.GrantTTL, time.Minute)),
		maxWait:    maxAskWait,
		asks:       map[string]*ask{},
	}
}

// failure is a remembered failure to get an answer. It is replayed as an
// error, never as a denial.
type failure struct{ err error }

// Check reports whether owner may be sent vehicle's data timestamped at,
// which takes every one of abilities. An error means there was no answer;
// it is never a denial.
func (c *Checker) Check(ctx context.Context, owner, vehicle string, abilities []string, at time.Time) (Decision, error) {
	key := cacheKey(owner, vehicle, abilities)
	var a *ask
	for a == nil {
		if v, ok := c.cache.Get(key); ok {
			switch v := v.(type) {
			case failure:
				countCache("negative_hit")
				return Denied, v.err
			case *Refusal:
				countCache("hit")
				return refused(v), nil
			case *delegation.Coverage:
				countCache("hit")
				return decide(v, abilities, at), nil
			}
		}
		if err := ctx.Err(); err != nil {
			return Denied, transient(err)
		}
		a = c.ask(key, owner, vehicle, abilities)
	}
	if err := c.wait(ctx, a); err != nil {
		return Denied, err
	}
	var refusal *Refusal
	switch {
	case a.err == nil:
		return decide(a.cov, abilities, at), nil
	case errors.As(a.err, &refusal):
		return refused(refusal), nil
	}
	return Denied, a.err
}

// wait returns nil once a is answered, or why it is no use waiting any longer.
// Both waits count from when the question was asked, so a question that is
// already old is not waited on for even a moment.
func (c *Checker) wait(ctx context.Context, a *ask) error {
	select {
	case <-a.done:
		return nil
	default:
	}
	quick := time.NewTimer(min(quickWait, c.maxWait) - time.Since(a.started))
	defer quick.Stop()
	select {
	case <-a.done:
		return nil
	case <-ctx.Done():
		return transient(ctx.Err())
	case <-quick.C:
	}
	select {
	case c.slow <- struct{}{}:
		defer func() { <-c.slow }()
	default:
		if c.waitIsVain() {
			countCache("error")
			return c.unanswered(errors.New("org host: no answer yet, and too many checks are waiting for it"))
		}
	}
	full := time.NewTimer(c.maxWait - time.Since(a.started))
	defer full.Stop()
	select {
	case <-a.done:
		return nil
	case <-ctx.Done():
		return transient(ctx.Err())
	case <-full.C:
		countCache("error")
		c.mu.Lock()
		// Waiting for its turn is not the host hanging.
		if !c.pace.on {
			c.hungAt = time.Now()
		}
		c.mu.Unlock()
		return c.unanswered(fmt.Errorf("org host: no answer in %s", c.maxWait))
	}
}

// waitIsVain reports whether the host is hanging or limiting vt, so that most
// waits would end without an answer.
func (c *Checker) waitIsVain() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pace.on || time.Since(c.hungAt) < hungFor
}

// ask joins the question key when it is being asked, and asks it otherwise. The
// question outlives the check that asked it, so its answer is remembered for
// the next one. It returns nil when the answer came in meanwhile.
func (c *Checker) ask(key, owner, vehicle string, abilities []string) *ask {
	c.mu.Lock()
	defer c.mu.Unlock()
	if a, ok := c.asks[key]; ok {
		return a
	}
	if _, ok := c.cache.Get(key); ok {
		return nil
	}
	a := &ask{key: key, owner: owner, vehicle: vehicle, abilities: abilities, started: time.Now(), done: make(chan struct{})}
	c.asks[key] = a
	if c.pace.on {
		c.pace.queue = append(c.pace.queue, a)
	} else {
		c.sendLocked(a)
	}
	return a
}

// sendLocked puts a to the org host.
func (c *Checker) sendLocked(a *ask) {
	if c.open >= maxAsks {
		c.giveUpOldestLocked()
	}
	ctx, cancel := context.WithTimeout(context.Background(), askTimeout)
	a.cancel, a.sentAt = cancel, time.Now()
	c.open++
	go func() {
		defer cancel()
		cov, err := c.authorizer.Authorize(ctx, a.owner, a.vehicle, a.abilities)
		c.answered(a, cov, err)
	}()
}

// answered takes what a's request came back with: the host limiting vt puts the
// question back in line, and anything else ends it.
func (c *Checker) answered(a *ask, cov *delegation.Coverage, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.asks[a.key] == a {
		c.open--
		a.cancel = nil
		var busy *BusyError
		if errors.As(err, &busy) {
			c.limitedLocked(a, busy.RetryAfter)
			return
		}
		delete(c.asks, a.key)
	}
	var refusal *Refusal
	if err == nil || errors.As(err, &refusal) {
		c.pace.ok++
		c.pace.okAt = time.Now()
	}
	a.cov, a.err = cov, err
	c.remember(a.key, a)
	close(a.done)
}

// giveUpOldestLocked cancels the request that has been open longest. Its
// failure is not remembered, so the vehicle's next message asks again.
func (c *Checker) giveUpOldestLocked() {
	var oldest *ask
	for _, a := range c.asks {
		if a.cancel != nil && (oldest == nil || a.sentAt.Before(oldest.sentAt)) {
			oldest = a
		}
	}
	if oldest == nil {
		return
	}
	oldest.cancel()
	c.open--
	delete(c.asks, oldest.key)
}

// remember caches a's answer, or its failure.
func (c *Checker) remember(key string, a *ask) {
	var refusal *Refusal
	switch {
	case a.err == nil:
		c.cache.Set(key, a.cov, c.cfg.GrantTTL)
		countCache("miss")
	case errors.As(a.err, &refusal):
		c.cache.Set(key, refusal, c.cfg.RefusalTTL)
		countCache("miss")
	case c.cfg.ErrorTTL > 0 && !errors.Is(a.err, context.Canceled):
		c.cache.Set(key, failure{err: a.err}, c.cfg.ErrorTTL)
		countCache("negative_set")
	default:
		// A cancelled request says nothing about the org host.
		countCache("error")
	}
}

func refused(r *Refusal) Decision {
	if r.Code == codeExclusiveHold {
		return Outside
	}
	return Denied
}

// decide reads a coverage for data timestamped at. A historical ability,
// which every read is, covers the times in its set. Any other ability is
// usable when the coverage lists it as live.
func decide(cov *delegation.Coverage, abilities []string, at time.Time) Decision {
	for _, ability := range abilities {
		if delegation.ClassOf(ability) == delegation.Historical {
			if !cov.Historical[ability].Contains(at) {
				return Outside
			}
			continue
		}
		if !slices.Contains(cov.Live, ability) {
			return Outside
		}
	}
	return Allowed
}

// cacheKey orders the abilities without touching the caller's slice, which
// is shared between evaluations.
func cacheKey(owner, vehicle string, abilities []string) string {
	sorted := slices.Clone(abilities)
	slices.Sort(sorted)
	return owner + "\x00" + vehicle + "\x00" + strings.Join(sorted, ",")
}
