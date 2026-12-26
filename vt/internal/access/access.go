// Package access answers whether a webhook's owner may be sent a vehicle's
// data: the question vt asks before it subscribes a vehicle and before every
// delivery.
//
// The org host decides. vt asks its POST /authorize, as its own DID, whether
// any grant gives the owner the abilities over the vehicle (or, for a webhook
// subscribed to a tag, whether the tag's delegation does), and gets back the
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
	"golang.org/x/sync/singleflight"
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

// UnderAuthorizer finds what caller may do with vehicle under the one
// delegation at uri. It answers as Authorizer does, with a *Refusal also when
// the delegation is gone or does not cover the vehicle, whatever other grant
// caller holds.
type UnderAuthorizer interface {
	AuthorizeUnder(ctx context.Context, uri, caller, vehicle string, abilities []string) (*delegation.Coverage, error)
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
	// be noticed. While somebody holds the vehicle exclusively it is
	// DefaultRefusalTTL at most.
	RefusalTTL time.Duration
	// ErrorTTL is how long a failure to get an answer is replayed without
	// asking again, so an org host outage is not met with a request per
	// evaluation. Negative disables it.
	ErrorTTL time.Duration
}

// askTimeout is how long one question may take. One that takes longer is not
// asked again for timeoutTTL, or each message of a vehicle the org host hangs
// on would hold a delivery slot that long. When the host said nothing to any
// other question meanwhile, not even an error, it is hanging, not slow, and vt
// stops asking for hangPause.
const (
	askTimeout = 5 * time.Second
	timeoutTTL = 30 * time.Second
	hangPause  = 10 * time.Second
)

// Checker asks an Authorizer and remembers its answers. Concurrent checks of
// one question ask it once.
//
// It also stops asking for a while when the org host says so (429), or hangs.
// Until then every check without a remembered answer fails at once, so its
// message is delivered again later and its slot is free for a vehicle whose
// answer is known. Nothing else slows a check down.
type Checker struct {
	authorizer Authorizer
	cfg        Config
	cache      *cache.Cache
	asks       singleflight.Group

	mu          sync.Mutex
	pausedUntil time.Time
	pauseErr    error
	heardAt     time.Time // when the host last said anything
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
	return &Checker{
		authorizer: a,
		cfg:        cfg,
		cache:      cache.New(cfg.GrantTTL, max(cfg.GrantTTL, time.Minute)),
	}
}

// failure is a remembered failure to get an answer. It is replayed as an
// error, never as a denial.
type failure struct{ err error }

// Check reports whether owner may be sent vehicle's data timestamped at,
// which takes every one of abilities. An error means there was no answer;
// it is never a denial.
func (c *Checker) Check(ctx context.Context, owner, vehicle string, abilities []string, at time.Time) (Decision, error) {
	return c.check(ctx, cacheKey(owner, vehicle, abilities), abilities, at, func(ctx context.Context) (*delegation.Coverage, error) {
		return c.authorizer.Authorize(ctx, owner, vehicle, abilities)
	})
}

// CheckUnder is Check under the one delegation at uri: whether that delegation
// gives owner vehicle's data timestamped at. A webhook subscribed to a tag is
// checked with it, so that another grant owner holds over a vehicle outside
// the tag sends it nothing. Its answers are remembered apart from Check's and
// from another delegation's.
func (c *Checker) CheckUnder(ctx context.Context, uri, owner, vehicle string, abilities []string, at time.Time) (Decision, error) {
	under, ok := c.authorizer.(UnderAuthorizer)
	if !ok {
		return Denied, fmt.Errorf("%w: nothing here asks under one delegation", ErrUnavailable)
	}
	return c.check(ctx, uri+"\x00"+cacheKey(owner, vehicle, abilities), abilities, at, func(ctx context.Context) (*delegation.Coverage, error) {
		return under.AuthorizeUnder(ctx, uri, owner, vehicle, abilities)
	})
}

// check answers from what is remembered under key, or puts question.
func (c *Checker) check(ctx context.Context, key string, abilities []string, at time.Time, question func(context.Context) (*delegation.Coverage, error)) (Decision, error) {
	if v, ok := c.cache.Get(key); ok {
		if _, failed := v.(failure); failed {
			countCache("negative_hit")
		} else {
			countCache("hit")
		}
		return answer(v, abilities, at)
	}
	if err := ctx.Err(); err != nil {
		return Denied, transient(err)
	}
	if err := c.paused(); err != nil {
		countCache("error")
		return Denied, err
	}
	// Detached: the answer is for every check that waits on it, and is
	// remembered whoever leaves.
	asked := c.asks.DoChan(key, func() (any, error) {
		return c.ask(context.WithoutCancel(ctx), key, question), nil
	})
	select {
	case res := <-asked:
		return answer(res.Val, abilities, at)
	case <-ctx.Done():
		return Denied, transient(ctx.Err())
	}
}

// answer reads what ask returned or the cache holds.
func answer(v any, abilities []string, at time.Time) (Decision, error) {
	switch v := v.(type) {
	case *Refusal:
		return refused(v), nil
	case *delegation.Coverage:
		return decide(v, abilities, at), nil
	default:
		return Denied, v.(failure).err
	}
}

// paused returns why nothing may be asked right now, or nil.
func (c *Checker) paused() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Now().Before(c.pausedUntil) {
		return c.pauseErr
	}
	return nil
}

// pause stops vt asking for d. The caller holds mu.
func (c *Checker) pause(d time.Duration, err error) {
	if until := time.Now().Add(d); until.After(c.pausedUntil) {
		c.pausedUntil, c.pauseErr = until, err
	}
}

// ask puts the question to the org host and remembers the *delegation.Coverage,
// *Refusal or failure it returns.
func (c *Checker) ask(ctx context.Context, key string, question func(context.Context) (*delegation.Coverage, error)) any {
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	cov, err := question(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	if ctx.Err() == nil {
		c.heardAt = time.Now()
	}
	var refusal *Refusal
	var busy *BusyError
	switch {
	case err == nil:
		c.cache.Set(key, cov, c.cfg.GrantTTL)
		countCache("miss")
		return cov
	case errors.As(err, &refusal):
		ttl := c.cfg.RefusalTTL
		if refusal.Code == codeExclusiveHold {
			// It ends by itself, as a rental does, and the grant counts again.
			ttl = min(ttl, DefaultRefusalTTL)
		}
		c.cache.Set(key, refusal, ttl)
		countCache("miss")
		return refusal
	case errors.As(err, &busy):
		c.pause(busy.RetryAfter, err)
		countCache("error")
		return failure{err: err}
	}
	ttl := c.cfg.ErrorTTL
	if ctx.Err() != nil {
		ttl = timeoutTTL
		if c.heardAt.Before(started) {
			c.pause(hangPause, transient(errors.New("org host: not answering")))
		}
	}
	// A cancelled request says nothing about the org host.
	if c.cfg.ErrorTTL > 0 && !errors.Is(err, context.Canceled) {
		c.cache.Set(key, failure{err: err}, ttl)
		countCache("negative_set")
	} else {
		countCache("error")
	}
	return failure{err: err}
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
